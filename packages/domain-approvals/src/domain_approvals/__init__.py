"""Immutable owner terms and current decision authority. No credential or user lookup."""

import hashlib
import json
import re
from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

type Value = str | int | bool
type Terms = tuple[tuple[str, Value], ...]
NAME = re.compile(r"[a-z][a-z0-9_-]{0,47}")


class Refused(ValueError):
    """No request content belongs in a refusal."""


def check(condition: bool) -> None:
    if not condition:
        raise Refused("Approval refused")


def instant(value: int) -> None:
    check(type(value) is int and 0 <= value < 2**63)


def identity(value: UUID) -> None:
    check(type(value) is UUID and value.int != 0)


def canonical(value: object) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


@dataclass(frozen=True, slots=True)
class Request:
    """The owner assigns the ID, policy operation, lifetime and authoritative terms."""

    identifier: UUID
    owner: UUID
    requester: UUID
    operation: str
    created: int
    expires: int
    terms: Terms
    description: str = ""

    def __post_init__(self) -> None:
        for item in (self.identifier, self.owner, self.requester):
            identity(item)
        instant(self.created)
        instant(self.expires)
        check(
            self.created < self.expires
            and type(self.operation) is str
            and NAME.fullmatch(self.operation) is not None
        )
        check(type(self.terms) is tuple and 0 < len(self.terms) <= 32)
        prior = ""
        for term in self.terms:
            check(type(term) is tuple and len(term) == 2)
            key, value = term
            check(type(key) is str and NAME.fullmatch(key) is not None and key > prior)
            prior = key
            check(
                type(value) is bool
                or (type(value) is int and -(2**63) <= value < 2**63)
                or (
                    type(value) is str
                    and 0 < len(value) <= 256
                    and value.isascii()
                    and value.isprintable()
                )
            )
        check(
            type(self.description) is str
            and len(self.description) <= 240
            and self.description.isprintable()
        )

    def statement(self) -> dict[str, object]:
        return {
            "version": 1,
            "metadata": {
                "id": str(self.identifier),
                "owner": str(self.owner),
                "requester": str(self.requester),
                "operation": self.operation,
                "created": self.created,
                "expires": self.expires,
                "terms": dict(self.terms),
            },
            "requester_supplied": {"description": self.description},
        }

    @property
    def fingerprint(self) -> str:
        """Compare with the inspected statement. This value proves no authority."""
        return hashlib.sha256(canonical(self.statement()).encode("ascii")).hexdigest()

    def inspection(self) -> dict[str, object]:
        return {**self.statement(), "fingerprint": self.fingerprint}

    def current(self, now: int) -> None:
        instant(now)
        check(self.created <= now < self.expires)


class Outcome(StrEnum):
    APPROVED = "approved"
    DENIED = "denied"


@dataclass(frozen=True, slots=True)
class Respondent:
    """Authenticate both IDs before constructing this reference. None means direct."""

    individual: UUID
    collector: UUID | None = None

    def __post_init__(self) -> None:
        identity(self.individual)
        if self.collector is not None:
            identity(self.collector)


@dataclass(frozen=True, slots=True)
class Group:
    identifier: UUID
    members: frozenset[UUID]

    def __post_init__(self) -> None:
        identity(self.identifier)
        check(type(self.members) is frozenset)
        for member in self.members:
            identity(member)
            check(member != self.identifier)


@dataclass(frozen=True, slots=True)
class Policy:
    """Owner-provided snapshot for one operation. Refresh at each decision and execution."""

    owner: UUID
    operation: str
    individuals: frozenset[UUID] = frozenset()
    groups: tuple[Group, ...] = ()
    delegations: frozenset[tuple[UUID, UUID]] = frozenset()

    def __post_init__(self) -> None:
        identity(self.owner)
        check(type(self.operation) is str and NAME.fullmatch(self.operation) is not None)
        check(type(self.individuals) is frozenset and type(self.delegations) is frozenset)
        check(type(self.groups) is tuple and all(type(g) is Group for g in self.groups))
        people = self.individuals.union(*(g.members for g in self.groups))
        collectors: set[UUID] = set()
        for pair in self.delegations:
            check(type(pair) is tuple and len(pair) == 2)
            collector, person = pair
            identity(collector)
            identity(person)
            collectors.add(collector)
        for subject in people:
            identity(subject)
        group_ids = {g.identifier for g in self.groups}
        check(len(group_ids) == len(self.groups) and not (group_ids & (people | collectors)))
        check(not people & collectors)

    def basis(self, request: Request, respondent: Respondent, *, now: int) -> UUID | None:
        """Return the eligible group or None for a direct individual authorization."""
        request.current(now)
        check((request.owner, request.operation) == (self.owner, self.operation))
        user = respondent.individual
        check(
            user != request.requester
            and respondent.collector != request.requester
            and (respondent.collector is None or (respondent.collector, user) in self.delegations)
        )
        if user in self.individuals:
            return None
        matches = [g.identifier for g in self.groups if user in g.members]
        if not matches:
            raise Refused("Approval refused")
        return min(matches)
