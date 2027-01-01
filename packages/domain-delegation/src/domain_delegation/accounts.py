"""Fresh, per-account System evidence for one enrolled resource owner."""

from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from domain_approvals.eligibility import observe

from domain_delegation import decode, encode
from domain_delegation.owner import User
from domain_delegation.schema import check, key, mapping, natural
from domain_delegation.transport import Publisher


@dataclass(frozen=True, slots=True)
class Account:
    """System namespace only. The host owns any UID translation."""

    uid: int
    user: User

    def __post_init__(self) -> None:
        check(type(self.uid) is int and 1000 <= self.uid < 60000 and type(self.user) is User)


@dataclass(frozen=True, slots=True)
class Lookup:
    """An issuer fixes the publisher locally. The peer selects exactly one active account."""

    publisher: Publisher
    subject: UUID | int

    def __post_init__(self) -> None:
        check(type(self.publisher) is Publisher)
        if type(self.subject) is UUID:
            check(self.subject.int != 0 and self.subject != self.publisher.route.owner)
        else:
            check(type(self.subject) is int and 1000 <= self.subject < 60000)

    def selector(self) -> bytes:
        if isinstance(self.subject, UUID):
            return self.subject.bytes
        return self.subject.to_bytes(4)

    @classmethod
    def parse(cls, publisher: Publisher, selector: bytes) -> "Lookup":
        check(type(selector) is bytes and len(selector) in (4, 16))
        return cls(
            publisher, UUID(bytes=selector) if len(selector) == 16 else int.from_bytes(selector)
        )

    def reply(self, challenge: bytes, account: Account | None) -> bytes:
        check(type(challenge) is bytes and len(challenge) == 16 and any(challenge))
        result = None
        if account is not None:
            check(type(account) is Account)
            person = account.user.individual
            check(person != self.publisher.route.owner and self.subject in (person, account.uid))
            result = {"individual": str(person), "uid": account.uid, "agent": account.user.agent}
        return encode(
            {
                "route": self.publisher.route.envelope(),
                "publisher": self.publisher.uid,
                "challenge": challenge.hex(),
                "selector": self.selector().hex(),
                "account": result,
            }
        )

    def verify(self, challenge: bytes, packet: bytes) -> Account | None:
        value = decode(packet)["account"]
        account = None
        if value is not None:
            data = mapping(value)
            agent = data["agent"]
            if type(agent) is not bool:
                raise ValueError
            account = Account(natural(data["uid"]), User(key(data["individual"]), agent))
        check(packet == self.reply(challenge, account))
        return account

    def current(self, endpoint: Path, *, issuer_uid: int) -> Account | None:
        """An authenticated negative is distinct from lost or unverifiable evidence."""
        try:
            return self.verify(*observe(endpoint, issuer_uid=issuer_uid, selector=self.selector()))
        except (KeyError, ValueError, TypeError, RecursionError):
            raise OSError("Account observation unavailable") from None
