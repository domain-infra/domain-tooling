"""Shared grantor decisions and readback. Owners provide live policy and bounded effects."""

from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol
from uuid import UUID, uuid4

from domain_approvals import Group, Outcome, Policy, Request, Respondent, identity, instant
from domain_approvals.client import query, validate
from domain_approvals.journal import Journal, Receipt

from domain_delegation import Caller, Invocation, Operation, Route, Ticket
from domain_delegation.ledger import Effect, Ledger, Record, State, write
from domain_delegation.schema import Message, Refused, check, key, mapping, natural


@dataclass(frozen=True, slots=True)
class Reviewers:
    """Current owner authority and independently verified ways to receive and decide."""

    policy: Policy
    reachable: frozenset[UUID]

    def __post_init__(self) -> None:
        check(type(self.policy) is Policy and type(self.reachable) is frozenset)
        for individual in self.reachable:
            identity(individual)

    def resolve(self, inv: Invocation) -> Policy:
        """Authenticate the declared responsibility, then narrow every responding duty."""
        policy = self.policy
        check(
            policy.owner == inv.ticket.caller.route.owner
            and policy.operation == inv.offer.operation
        )
        responsible = mapping(inv.offer.describe()["responsible"])
        principal = key(responsible["id"])
        if responsible["kind"] == "user":
            check(principal in policy.individuals)
        else:
            check(any(group.identifier == principal for group in policy.groups))
        excluded = {inv.ticket.caller.identity, inv.consumer}
        available = self.reachable - excluded
        return replace(
            policy,
            individuals=policy.individuals & available,
            groups=tuple(
                Group(group.identifier, group.members & available) for group in policy.groups
            ),
            delegations=frozenset(
                (collector, person)
                for collector, person in policy.delegations
                if person in available and collector not in excluded
            ),
        )


def individuals(policy: Policy) -> frozenset[UUID]:
    return policy.individuals.union(*(group.members for group in policy.groups))


class Authority(Protocol):
    """All arguments are typed. No caller-selected handlers, paths or commands."""

    def describe(self, caller: Caller) -> tuple[Operation, ...]: ...
    def authorize(self, invocation: Invocation) -> bool: ...
    def reviewers(self, invocation: Invocation) -> Reviewers: ...
    def purpose(self, invocation: Invocation) -> str: ...
    def provision(self, invocation: Invocation, effect: Effect) -> None: ...
    def observe(self, reference: UUID) -> Effect | None: ...
    def administrator(self, actor: UUID, invocation: Invocation) -> bool: ...


def required(inv: Invocation) -> bool:
    return inv.offer.describe()["approval"] == "required"


def eligible(policy: Policy, item: Record, actor: Respondent, now: int) -> bool:
    if actor.individual == item.invocation.consumer or actor.collector == item.invocation.consumer:
        return False
    try:
        policy.basis(item.request, actor, now=now)
    except ValueError:
        return False
    return True


@dataclass(frozen=True, slots=True)
class Grantor:
    owner: UUID
    path: Path
    authority: Authority
    clock: Callable[[], int]
    ttl: int

    def __post_init__(self) -> None:
        identity(self.owner)
        instant(self.ttl)
        check(self.ttl > 0)

    def describe(self, caller: Caller) -> tuple[Operation, ...]:
        check(caller.route.owner == self.owner)
        return self.authority.describe(caller)

    def authorize(self, request: Invocation) -> bool:
        offers = self.describe(request.ticket.caller)
        current = [op for op in offers if op.operation == request.offer.operation]
        return (
            current == [request.offer]
            and request.offer.bind(dict(request.terms)) == request.terms
            and self.authority.authorize(request) is True
        )

    def policy(self, inv: Invocation) -> Policy:
        """Only current, reachable respondents for the advertised responsibility."""
        check(inv.ticket.caller.route.owner == self.owner)
        return self.authority.reviewers(inv).resolve(inv)

    def _candidates(self, inv: Invocation) -> frozenset[UUID]:
        try:
            return individuals(self.policy(inv))
        except OSError:
            return frozenset()

    def pending(self, inv: Invocation) -> State:
        if not required(inv):
            return State.APPROVED
        return State.PENDING if self._candidates(inv) else State.BLOCKED

    def recipients(self, ticket: Ticket) -> tuple[UUID, ...]:
        """Owner-only routing snapshot. Recheck before each handoff. Never return it to a caller."""
        with write(self.path, self.owner, self.clock) as tx:
            item = self.refresh(tx, tx.get(ticket))
            if item.state != State.PENDING:
                return ()
            return tuple(sorted(self._candidates(item.invocation)))

    def valid_decision(self, tx: Ledger, item: Record, *, consumed: bool) -> bool:
        if not required(item.invocation):
            return True
        entry = Journal(tx.db).receipt(item.request)
        if (
            entry is None
            or entry.outcome != Outcome.APPROVED
            or (entry.consumed is not None) != consumed
            or not item.request.created
            <= entry.decided
            <= tx.now
            < entry.valid_until
            <= item.request.expires
        ):
            return False
        policy = self.policy(item.invocation)
        return (
            eligible(policy, item, entry.respondent, tx.now)
            and policy.basis(item.request, entry.respondent, now=tx.now) == entry.group
        )

    def refresh(self, tx: Ledger, item: Record) -> Record:
        """Check the live grant independently of polling, scheduled cleanup and cached offers."""
        return self._refresh(tx, item)[0]

    def _refresh(
        self, tx: Ledger, item: Record, *, report_unavailable: bool = False
    ) -> tuple[Record, Policy | None]:
        """Return the same policy observation used to establish pending status."""
        state = item.state
        policy = None
        if state in (State.CANCELLED, State.DENIED, State.EXPIRED, State.REVOKED):
            return item, None
        effect = item.effect
        if effect is not None and required(item.invocation):
            # A restored effect without its one-use decision is not proof of access.
            entry = Journal(tx.db).receipt(item.request)
            if entry is None or entry.consumed is None:
                raise Refused
            check(
                entry.outcome == Outcome.APPROVED
                and item.request.created <= entry.decided <= entry.consumed <= tx.now
                and entry.consumed < entry.valid_until <= item.request.expires
            )
        if (effect is None and tx.now >= (item.valid_until or item.request.expires)) or (
            effect is not None and effect.deadline is not None and tx.now >= effect.deadline
        ):
            state = State.EXPIRED
        elif not self.authorize(item.invocation):
            state = State.REVOKED
        elif state in (State.PENDING, State.BLOCKED):
            check(required(item.invocation))
            try:
                policy = self.policy(item.invocation)
            except OSError:
                if report_unavailable:
                    raise
            state = State.PENDING if policy is not None and individuals(policy) else State.BLOCKED
        elif state == State.APPROVED:
            if not self.valid_decision(tx, item, consumed=False):
                state = State.REVOKED
        elif (
            effect is not None
            and state == State.ACTIVE
            and self.authority.observe(effect.reference) != effect
        ):
            state = State.RECONCILE
        return (item if state == item.state else tx.transition(item, state)), policy

    def request(self, request: Invocation) -> Message:
        with write(self.path, self.owner, self.clock) as tx:
            check(self.authorize(request))
            prior = tx.lookup(request.ticket.identifier)
            if prior is not None:
                check(prior.invocation == request)
                return self.refresh(tx, prior).result()
            return tx.submit(request, self.ttl, self.pending(request)).result()

    def status(self, ticket: Ticket) -> Message:
        with write(self.path, self.owner, self.clock) as tx:
            return self.refresh(tx, tx.get(ticket)).result()

    def cancel(self, ticket: Ticket) -> Message:
        with write(self.path, self.owner, self.clock) as tx:
            item = self.refresh(tx, tx.get(ticket))
            if item.state == State.CANCELLED:
                return item.result()
            check(item.state in (State.PENDING, State.APPROVED, State.BLOCKED))
            return tx.transition(item, State.CANCELLED, actor=ticket.caller.identity).result()

    def reviewable(
        self, tx: Ledger, identifier: UUID, respondent: Respondent, *, route: Route | None = None
    ) -> tuple[Record, Policy]:
        item = tx.lookup(identifier)
        if item is None or item.state != State.PENDING:
            raise Refused
        check(route is None or item.invocation.ticket.caller.route == route)
        check(self.authorize(item.invocation))
        policy = self.policy(item.invocation)
        check(eligible(policy, item, respondent, tx.now))
        return item, policy

    def _inbox(
        self, respondent: Respondent, route: Route | None, *, notice: bool
    ) -> tuple[Request, ...]:
        """Share ordering and eligibility. An unavailable observation cannot clear a notice."""
        pending: list[Request] = []
        with write(self.path, self.owner, self.clock) as tx:
            rows = tx.db.execute(
                "SELECT id FROM requests WHERE state IN ('pending','blocked') ORDER BY created,id"
            )
            for row in rows.fetchall():
                item = tx.lookup(key(row["id"]))
                if item is None:
                    raise Refused
                if route is not None and item.invocation.ticket.caller.route != route:
                    continue
                item, policy = self._refresh(tx, item, report_unavailable=notice)
                if (
                    item.state == State.PENDING
                    and policy is not None
                    and eligible(policy, item, respondent, tx.now)
                ):
                    pending.append(item.request)
                    if notice or len(pending) == 64:
                        break
        return tuple(pending)

    def outstanding(
        self, respondent: Respondent, *, route: Route | None = None
    ) -> tuple[UUID, ...]:
        return tuple(r.identifier for r in self._inbox(respondent, route, notice=False))

    def first_notice(self, route: Route, individual: UUID) -> Request | None:
        """Owner only. Authenticate the agent account independently at the System endpoint."""
        check(route.owner == self.owner)
        pending = self._inbox(Respondent(individual), route, notice=True)
        return pending[0] if pending else None

    def inspect(
        self, identifier: UUID, respondent: Respondent, *, route: Route | None = None
    ) -> Request:
        with write(self.path, self.owner, self.clock) as tx:
            return self.reviewable(tx, identifier, respondent, route=route)[0].request

    def decide(
        self,
        identifier: UUID,
        respondent: Respondent,
        reviewed: str,
        outcome: Outcome,
        until: int,
        *,
        route: Route | None = None,
    ) -> Receipt:
        """The caller supplies an independently authenticated respondent."""
        with write(self.path, self.owner, self.clock) as tx:
            item, policy = self.reviewable(tx, identifier, respondent, route=route)
            receipt = Journal(tx.db).record(
                item.request, reviewed, respondent, outcome, policy, now=tx.now, valid_until=until
            )
            tx.transition(
                item,
                State.APPROVED if outcome == Outcome.APPROVED else State.DENIED,
                actor=respondent.individual,
            )
            return receipt

    def review(
        self, respondent: Respondent, packet: Message, *, route: Route | None = None
    ) -> Message:
        """Serve the shared Approvals protocol after independent respondent authentication."""
        action = packet["review"]
        check(type(packet["version"]) is int and packet["version"] == 1)
        if type(action) is not str:
            raise Refused
        person = str(respondent.individual) if "identity" in packet else None
        identifier = None if action == "list" else str(key(packet["id"]))
        fingerprint = packet.get("fingerprint")
        until = packet.get("until")
        if fingerprint is not None and type(fingerprint) is not str:
            raise Refused
        if until is not None and type(until) is not int:
            raise Refused
        check(query(action, identifier, fingerprint, until, individual=person) == packet)
        if action == "list":
            reply: Message = {
                "version": 1,
                "pending": [str(i) for i in self.outstanding(respondent, route=route)],
            }
        elif action == "show":
            reply = self.inspect(key(identifier), respondent, route=route).inspection()
        else:
            if fingerprint is None or until is None:
                raise Refused
            outcome = Outcome.APPROVED if action == "approve" else Outcome.DENIED
            receipt = self.decide(
                key(identifier), respondent, fingerprint, outcome, until, route=route
            )
            reply = {
                "version": 1,
                "id": identifier,
                "outcome": outcome.value,
                "until": until,
                "individual": str(respondent.individual),
                "group": str(receipt.group) if receipt.group else None,
            }
        validate(packet, reply)
        return reply

    def reserve(self, tx: Ledger, item: Record) -> Record:
        inv = item.invocation
        check(item.state == State.APPROVED)
        if required(inv):
            Journal(tx.db).consume(item.request, self.policy(inv), now=tx.now)
        deadline = None
        if inv.offer.describe()["lifetime"] == "lease":
            deadline = tx.now + natural(dict(inv.terms)["seconds"])
        effect = Effect(
            uuid4(), item.request.fingerprint, inv.consumer, deadline, self.authority.purpose(inv)
        )
        return tx.transition(item, State.RECONCILE, effect=effect)

    def before_effect(self, tx: Ledger, item: Record) -> Ledger:
        # Owner readback may block. Sample time and policy again at the enforcement point.
        check(self.authorize(item.invocation))
        now = self.clock()
        instant(now)
        check(now >= tx.now)
        tx.db.execute("UPDATE authority SET observed=? WHERE slot=1", (now,))
        return replace(tx, now=now)

    def fulfill(self, ticket: Ticket) -> Message:
        """Commit a unique effect before dispatch. A second worker may only reconcile."""
        with write(self.path, self.owner, self.clock) as tx:
            item = self.refresh(tx, tx.get(ticket))
            if item.state != State.APPROVED:
                return item.result()
            reserved = self.reserve(tx, item)
        with write(self.path, self.owner, self.clock) as tx:
            item = self.refresh(tx, tx.get(ticket))
            if item != reserved:
                return item.result()
            effect = item.effect
            if effect is None:
                raise Refused
            if self.authority.observe(effect.reference) is not None:
                raise Refused
            tx = self.before_effect(tx, item)
            if effect.deadline is not None and tx.now >= effect.deadline:
                return tx.transition(item, State.EXPIRED).result()
            if tx.now >= item.request.expires or not self.valid_decision(tx, item, consumed=True):
                return tx.transition(item, State.REVOKED).result()
            self.authority.provision(item.invocation, effect)
        return self.reconcile(ticket)

    def reconcile(self, ticket: Ticket) -> Message:
        """No replay. Only an exact resource-owner readback can release the reference."""
        with write(self.path, self.owner, self.clock) as tx:
            item = self.refresh(tx, tx.get(ticket))
            effect = item.effect
            if (
                item.state == State.RECONCILE
                and effect is not None
                and self.authority.observe(effect.reference) == effect
            ):
                tx = self.before_effect(tx, item)
                if effect.deadline is not None and tx.now >= effect.deadline:
                    return tx.transition(item, State.EXPIRED).result()
                item = tx.transition(item, State.ACTIVE)
            return item.result()

    def revoke(self, ticket: Ticket, actor: UUID) -> Message:
        identity(actor)
        with write(self.path, self.owner, self.clock) as tx:
            item = tx.get(ticket)
            check(self.authority.administrator(actor, item.invocation) is True)
            if item.state == State.REVOKED:
                return item.result()
            check(
                item.state
                in (State.BLOCKED, State.PENDING, State.APPROVED, State.RECONCILE, State.ACTIVE)
            )
            return tx.transition(item, State.REVOKED, actor=actor).result()

    def use(
        self, consumer: UUID, reference: UUID, action: Callable[[Invocation, Effect], None]
    ) -> None:
        """Only for ongoing grants. The resource owner supplies a fixed bounded operation."""
        identity(consumer)
        identity(reference)
        with write(self.path, self.owner, self.clock) as tx:
            row = tx.db.execute(
                "SELECT id FROM requests WHERE reference=?", (str(reference),)
            ).fetchone()
            if row is None:
                raise Refused
            item = tx.lookup(key(row["id"]))
            if item is None or item.invocation.consumer != consumer:
                raise Refused
            item = self.refresh(tx, item)
            check(item.invocation.offer.describe()["lifetime"] != "once")
            if item.state == State.ACTIVE and item.effect is not None:
                tx = self.before_effect(tx, item)
                if item.effect.deadline is None or tx.now < item.effect.deadline:
                    action(item.invocation, item.effect)
                    return
                tx.transition(item, State.EXPIRED)
        raise Refused
