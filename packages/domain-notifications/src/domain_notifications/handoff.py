"""A private dispatch for a registered provider. No caller-directed URL, topic or thread."""

import hashlib
from dataclasses import dataclass
from urllib.parse import urlsplit
from uuid import UUID

from domain_config import HOST, NAME, Invalid, table, text
from domain_config.statements import canonical, check, unpack

from .delivery import Notice
from .event import MAX_LIFETIME, Channel, Kind, Severity, clock, valid

PATH = "/v1/notifications"
LIMIT = 2048


@dataclass(frozen=True, slots=True, repr=False)
class Reference:
    """The hosting app retrieves the current event through its own authenticated channel."""

    issuer: UUID
    subject: UUID

    def __post_init__(self) -> None:
        valid(self.issuer)
        valid(self.subject)


def portal(value: object) -> str:
    """Only the collector's bare canonical HTTPS link can leave System."""
    if type(value) is not str:
        raise ValueError
    url = urlsplit(value)
    host = url.hostname
    if not host or not HOST.fullmatch(host) or url.port == 0:
        raise ValueError
    check(all(NAME.fullmatch(s) for s in host.split(".")))
    check(host == "localhost" or ("." in host and not host.split(".")[-1].isdigit()))
    suffix = f":{url.port}" if url.port not in (None, 443) else ""
    check(value == f"https://{host}{suffix}/")
    return value


def _instant(value: object) -> int:
    if type(value) is not int:
        raise Invalid
    clock(value)
    return value


@dataclass(frozen=True, slots=True, repr=False)
class Dispatch:
    notice: Notice
    provider: Channel
    binding: UUID
    created: int
    reference: Reference | None = None

    def __post_init__(self) -> None:
        check(type(self.provider) is Channel and type(self.notice) is Notice)
        item = self.notice
        valid(item.identifier)
        valid(item.recipient)
        valid(item.route)
        valid(self.binding)
        check(type(item.kind) is Kind and type(item.severity) is Severity)
        clock(self.created)
        clock(item.expires)
        check(0 < item.expires - self.created <= MAX_LIFETIME)
        if self.provider is Channel.WAKE:
            check(type(self.reference) is Reference)
        else:
            check(self.reference is None)

    def require_current(self, provider: Channel, now: int) -> None:
        clock(now)
        check(provider is self.provider and self.created <= now < self.notice.expires)

    def _intent(self) -> dict[str, object]:
        item = self.notice
        data: dict[str, object] = {
            "version": 1,
            "delivery": str(item.identifier),
            "recipient": str(item.recipient),
            "provider": self.provider.value,
            "kind": item.kind.value,
            "severity": item.severity.value,
            "created": self.created,
            "expires": item.expires,
        }
        if self.reference:
            data["reference"] = {
                "issuer": str(self.reference.issuer),
                "subject": str(self.reference.subject),
            }
        return data

    def intent_digest(self) -> bytes:
        """Allow a verified human fallback only after a definite non-effect."""
        return hashlib.sha256(canonical(self._intent())).digest()

    def encode(self) -> bytes:
        return canonical(
            dict(self._intent(), route=str(self.notice.route), binding=str(self.binding))
        )

    def digest(self) -> bytes:
        return hashlib.sha256(self.encode()).digest()

    def accepted(self) -> bytes:
        """A provider receipt for exactly this POST, never an acknowledgment or decision."""
        return canonical(
            {"version": 1, "accepted": str(self.notice.identifier), "digest": self.digest().hex()}
        )

    @classmethod
    def decode(cls, body: bytes) -> "Dispatch":
        check(0 < len(body) <= LIMIT)
        data = unpack(body)
        try:
            ref = None
            if "reference" in data:
                keys = table(data["reference"])
                ref = Reference(UUID(text(keys["issuer"])), UUID(text(keys["subject"])))
            item = Notice(
                UUID(text(data["delivery"])),
                UUID(text(data["recipient"])),
                UUID(text(data["route"])),
                Kind(text(data["kind"])),
                Severity(text(data["severity"])),
                _instant(data["expires"]),
            )
            request = cls(
                item,
                Channel(text(data["provider"])),
                UUID(text(data["binding"])),
                _instant(data["created"]),
                ref,
            )
            check(request.encode() == body)
            return request
        except (ValueError, KeyError):
            raise Invalid("Invalid notification dispatch") from None
