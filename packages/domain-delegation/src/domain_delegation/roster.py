"""One System observation for all review duties enrolled on a grantor route."""

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from uuid import UUID

from domain_approvals import Group, Policy, canonical, identity
from domain_approvals.eligibility import LIMIT, observe

from domain_delegation import Invocation, Route
from domain_delegation.fulfillment import Reviewers, individuals
from domain_delegation.schema import Refused, check, key, mapping, natural, sequence


@dataclass(frozen=True, slots=True)
class Duties:
    """The owner and System pin the same enrollment independently of the caller."""

    route: Route
    individuals: frozenset[UUID]
    groups: frozenset[UUID]

    def __post_init__(self) -> None:
        check(type(self.route) is Route)
        check(type(self.individuals) is frozenset and type(self.groups) is frozenset)
        subjects = self.individuals | self.groups
        check(bool(subjects) and self.individuals.isdisjoint(self.groups))
        check(self.route.owner not in subjects)
        for subject in subjects:
            identity(subject)

    def decode(self, challenge: bytes, packet: bytes, *, proposed: bool = False) -> "Roster":
        check(type(packet) is bytes and 0 < len(packet) <= LIMIT)
        try:
            data = mapping(json.loads(packet.decode("ascii")))
            result = Roster(
                self,
                frozenset((key(k), natural(v)) for k, v in mapping(data["users"]).items()),
                frozenset(
                    Group(key(k), frozenset(key(i) for i in sequence(v)))
                    for k, v in mapping(data["members"]).items()
                ),
                frozenset(key(k) for k in sequence(data["reachable"])),
                proposed=proposed,
                agents=frozenset(key(i) for i in sequence(data["agents"])),
            )
            # Re-encoding checks the envelope, purpose, challenge, exact subjects and uniqueness.
            check(result.encode(challenge) == packet)
            return result
        except (ValueError, TypeError, KeyError, RecursionError):
            raise Refused("Invalid reviewer observation") from None

    def current(self, endpoint: Path, *, issuer_uid: int) -> "Roster":
        """Read one current reply. A missing observation never asserts an empty membership."""
        try:
            return self.decode(*observe(endpoint, issuer_uid=issuer_uid))
        except ValueError:
            raise OSError("Reviewer observation unavailable") from None


@dataclass(frozen=True, slots=True)
class Roster:
    """Active identities, System UIDs, memberships and verified coverage under one lock."""

    duties: Duties
    users: frozenset[tuple[UUID, int]]
    members: frozenset[Group]
    reachable: frozenset[UUID]
    proposed: bool = False
    agents: frozenset[UUID] = field(default=frozenset(), kw_only=True)

    def __post_init__(self) -> None:
        check(type(self.duties) is Duties and type(self.proposed) is bool)
        check(type(self.users) is type(self.members) is type(self.reachable) is frozenset)
        for pair in self.users:
            check(type(pair) is tuple and len(pair) == 2)
            person, uid = pair
            identity(person)
            check(type(uid) is int and 1000 <= uid < 60000)
        people = frozenset(person for person, _ in self.users)
        check(len(people) == len(self.users) == len({uid for _, uid in self.users}))
        check(people.isdisjoint(self.duties.groups) and self.duties.route.owner not in people)
        check(all(type(g) is Group for g in self.members))
        check(len(self.members) == len(self.duties.groups))
        check(frozenset(g.identifier for g in self.members) == self.duties.groups)
        grouped = frozenset[UUID]().union(*(g.members for g in self.members))
        check(grouped <= people <= grouped | self.duties.individuals)
        check(self.reachable <= people)
        check(type(self.agents) is frozenset and self.agents <= people)

    def agents_only(self) -> "Roster":
        """Narrow both live and proposed reachability to verified agent accounts."""
        return replace(self, reachable=self.reachable & self.agents)

    def encode(self, challenge: bytes) -> bytes:
        check(type(challenge) is bytes and len(challenge) == 16 and any(challenge))
        packet = canonical(
            {
                "route": self.duties.route.envelope(),
                "kind": "proposed" if self.proposed else "current",
                "challenge": challenge.hex(),
                "individuals": sorted(map(str, self.duties.individuals)),
                "users": {str(k): v for k, v in self.users},
                "members": {str(g.identifier): sorted(map(str, g.members)) for g in self.members},
                "reachable": sorted(map(str, self.reachable)),
                "agents": sorted(map(str, self.agents)),
            }
        ).encode("ascii")
        check(len(packet) <= LIMIT)
        return packet

    def coverage(self, selected: Duties, *, pending: Invocation | None = None) -> frozenset[UUID]:
        """Check the selected operation's duties together, including pending changes."""
        if pending is None:
            return self._available(selected)
        return individuals(self._reviewers(pending, selected, frozenset()).resolve(pending))

    def _available(self, selected: Duties) -> frozenset[UUID]:
        check(selected.route == self.duties.route)
        check(
            selected.individuals <= self.duties.individuals
            and selected.groups <= self.duties.groups
        )
        assigned = selected.individuals.union(
            *(g.members for g in self.members if g.identifier in selected.groups)
        )
        return self.reachable & assigned

    def reviewers(
        self,
        inv: Invocation,
        selected: Duties,
        *,
        delegations: frozenset[tuple[UUID, UUID]] = frozenset(),
    ) -> Reviewers:
        """The grantor selects responsibilities and independently authorizes collectors."""
        check(not self.proposed)
        return self._reviewers(inv, selected, delegations)

    def _reviewers(
        self, inv: Invocation, selected: Duties, delegations: frozenset[tuple[UUID, UUID]]
    ) -> Reviewers:
        check(inv.ticket.caller.route == selected.route)
        available = self._available(selected)
        policy = Policy(
            selected.route.owner,
            inv.offer.operation,
            selected.individuals,
            tuple(
                sorted(
                    (g for g in self.members if g.identifier in selected.groups),
                    key=lambda g: g.identifier,
                )
            ),
            delegations,
        )
        return Reviewers(policy, available)
