"""Verify durable owner behavior using only the installed grantor wheels and synthetic state."""

import json
import os
import socket
import sys
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID, uuid4

import domain_delegation
from domain_approvals import Group, Outcome, Respondent
from domain_approvals.client import inspection, query
from domain_approvals.journal import Journal, Receipt
from domain_delegation import Caller, Invocation, Operation, Route, Ticket, decode, encode
from domain_delegation.coverage import check_coverage
from domain_delegation.fulfillment import Grantor, Reviewers
from domain_delegation.ledger import Effect, initialize, write
from domain_delegation.owner import Channels, Endpoint, User
from domain_delegation.roster import Duties, Roster
from domain_delegation.schema import Message, Refused, check, key, mapping
from domain_delegation.transport import Publisher, exchange, serve

OWNER, GENERATION, ACTOR, CONSUMER, TEAM, REVIEWER, ADMIN, REVISION, COLLECTOR = (
    UUID(int=n) for n in range(1, 10)
)
CALLER = Caller(Route(OWNER, GENERATION, "workspace", "build"), ACTOR)
APPROVER = Respondent(REVIEWER, COLLECTOR)


class Participant:
    """A disposable resource owner with independently observable synthetic effects."""

    def __init__(self, *, lifetime: str = "lease", standing: bool = False) -> None:
        self.now = 100
        self.active = True
        self.reachable = True
        self.lifetime = lifetime
        self.standing = standing
        self.members = frozenset({REVIEWER, CONSUMER, ACTOR})
        self.named: frozenset[UUID] = frozenset()
        self.additional: tuple[Group, ...] = ()
        self.offline: frozenset[UUID] = frozenset()
        self.revision = REVISION
        self.route = CALLER.route
        self.effects: dict[UUID, Effect] = {}
        self.attempts: list[Invocation] = []
        self.fault = ""

    def describe(self, caller: Caller) -> tuple[Operation, ...]:
        if caller.route != self.route or caller.identity != ACTOR or not self.active:
            return ()
        fields: Message = {"project": {"type": "name"}}
        if self.lifetime == "lease":
            fields["seconds"] = {"type": "integer", "min": 1, "max": 60}
        return (
            Operation(
                {
                    "operation": "reserve",
                    "revision": str(self.revision),
                    "description": "Reserve an isolated project",
                    "responsible": {"kind": "group", "id": str(TEAM)},
                    "eligibility": "requestable",
                    "approval": "standing" if self.standing else "required",
                    "lifetime": self.lifetime,
                    "renewable": False,
                    "inputs": fields,
                    "requires": [],
                }
            ),
        )

    def authorize(self, invocation: Invocation) -> bool:
        return (
            self.active
            and invocation.consumer == CONSUMER
            and dict(invocation.terms)["project"] == "fixture"
        )

    def reviewers(self, invocation: Invocation) -> Reviewers:
        if not self.reachable:
            raise ConnectionError
        groups = frozenset((Group(TEAM, self.members), *self.additional))
        duties = Duties(CALLER.route, self.named, frozenset(g.identifier for g in groups))
        live = self.named.union(*(group.members for group in groups))
        # The synthetic System supplies one coherent projection for this enrollment.
        observation = Roster(
            duties,
            frozenset((person, uid) for uid, person in enumerate(sorted(live), 1000)),
            groups,
            live - self.offline,
        )
        challenge = uuid4().bytes
        current = duties.decode(challenge, observation.encode(challenge))
        return current.reviewers(
            invocation, duties, delegations=frozenset({(COLLECTOR, REVIEWER)})
        )

    def purpose(self, invocation: Invocation) -> str:
        return {"lease": "lease", "durable": "service", "once": "repository"}[self.lifetime]

    def provision(self, invocation: Invocation, effect: Effect) -> None:
        check(self.authorize(invocation) and effect.reference not in self.effects)
        self.attempts.append(invocation)
        if self.fault == "before":
            raise ConnectionError
        self.effects[effect.reference] = effect
        if self.fault == "after":
            raise ConnectionError

    def observe(self, reference: UUID) -> Effect | None:
        return self.effects.get(reference)

    def administrator(self, actor: UUID, invocation: Invocation) -> bool:
        return actor == ADMIN

    def invocation(self) -> Invocation:
        (offer,) = self.describe(CALLER)
        values: Message = {"project": "fixture"}
        if self.lifetime == "lease":
            values["seconds"] = 30
        return Invocation(Ticket(CALLER, uuid4()), CONSUMER, offer, offer.bind(values))

    def grantor(self, path: Path) -> Grantor:
        return Grantor(OWNER, path, self, lambda: self.now, 60)


def approve(owner: Grantor, inv: Invocation) -> None:
    identifier = str(inv.ticket.identifier)
    check(owner.review(APPROVER, query("list"))["pending"] == [identifier])
    req = inspection(owner.review(APPROVER, query("show", identifier)))
    receipt = owner.review(
        APPROVER, query("approve", identifier, req.fingerprint, 120, individual=str(REVIEWER))
    )
    check(receipt["individual"] == str(REVIEWER) and receipt["group"] == str(TEAM))
    check(owner.status(inv.ticket)["deadline"] == 120)


def installed(root: Path, lifetime: str, standing: bool) -> None:
    from concurrent.futures import ThreadPoolExecutor

    path = root / "operations.sqlite"
    initialize(path, OWNER)
    resource = Participant(lifetime=lifetime, standing=standing)
    resource.reachable = not standing
    grantor = resource.grantor(path)
    publisher = Publisher(CALLER.route, os.getuid())
    directory = root / str(OWNER)
    directory.mkdir(mode=0o700)
    inv = resource.invocation()
    token = inv.ticket.identifier
    packet = CALLER.request(token, inv.offer, CONSUMER, dict(inv.terms))
    with (
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener,
        ThreadPoolExecutor(1) as executor,
    ):
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        listener.settimeout(5)
        listener.bind(str(directory / "operations.sock"))
        listener.listen()

        def call(message: Message) -> Message:
            def accept() -> None:
                with listener.accept()[0] as peer:
                    serve(peer, lambda _: publisher, lambda _: ACTOR, resource.grantor(path))

            task = executor.submit(accept)
            reply = exchange(lambda: publisher, message, root=root, administrator=os.getuid())
            task.result()
            return mapping(reply["result"])

        check(call(packet)["state"] == ("approved" if standing else "pending"))
        if not standing:
            approve(grantor, inv)
        check(not resource.attempts and call(CALLER.query("status", token))["reference"] is None)
        resource.fault = "after"
        try:
            grantor.fulfill(inv.ticket)
        except ConnectionError:
            pass
        else:
            raise AssertionError
        check(call(packet)["state"] == "reconcile")
        restarted = resource.grantor(path)
        check(restarted.fulfill(inv.ticket)["reference"] is None)
        result = restarted.reconcile(inv.ticket)
        check(result == call(CALLER.query("status", token)) == call(packet))
        check(result["state"] == "active" and resource.attempts == [inv])
        reference = key(result["reference"])
        used: list[Effect] = []

        def use() -> None:
            restarted.use(CONSUMER, reference, lambda request, effect: used.append(effect))

        if lifetime != "once":
            use()
            check(used == [resource.effects[reference]])
            if lifetime == "lease":
                resource.now = 130
            else:
                resource.now = 300
                check(call(CALLER.query("status", token))["state"] == "active")
                restarted.revoke(inv.ticket, ADMIN)
        try:
            use()
        except Refused:
            pass
        else:
            raise AssertionError
        check(len(used) == int(lifetime != "once") and len(resource.attempts) == 1)


def interrupt(path: Path, inv: Invocation, stage: str) -> None:
    """Exit a disposable child before SQLite unwinds or the caller sees a reply."""
    owner = Participant().grantor(path)
    if stage == "decision":
        approve(owner, inv)
        os._exit(65)
    with write(path, OWNER, owner.clock) as tx:
        item = owner.refresh(tx, tx.get(inv.ticket))
        reserved = owner.reserve(tx, item)
        check(reserved.effect is not None)
        if stage == "uncommitted":
            os._exit(65)
    check(stage == "committed")
    os._exit(65)


def interrupted(root: Path) -> None:
    """Recover one decision and one reservation independently of delivery."""
    from multiprocessing import get_context

    from domain_notifications import delivery
    from domain_notifications.event import Event, Kind, Severity

    path = root / "operations.sqlite"
    initialize(path, OWNER)
    resource = Participant()
    inv = resource.invocation()
    ticket = inv.ticket
    owner = resource.grantor(path)
    check(owner.request(inv)["state"] == "pending")
    request = owner.inspect(ticket.identifier, APPROVER)
    notices = root / "delivery.sqlite"
    delivery.initialize(notices)
    event = Event(
        ticket.identifier,
        OWNER,
        GENERATION,
        TEAM,
        Kind.DECISION_REQUESTED,
        Severity.INFO,
        100,
        160,
    )
    directory = delivery.Directory(
        frozenset({delivery.Grant(OWNER, GENERATION, TEAM, frozenset({event.kind}))}),
        {REVIEWER: (uuid4(),)},
        {TEAM: frozenset({REVIEWER})},
    )
    queue = delivery.Notifications(notices, directory)
    check(queue.submit(OWNER, event, 100) == ticket.identifier)
    claim = queue.claim(100)
    assert claim is not None and claim.recipient == REVIEWER

    def crash(stage: str) -> Receipt:
        child = get_context("spawn").Process(target=interrupt, args=(path, inv, stage))
        child.start()
        try:
            child.join(timeout=10)
            check(child.exitcode == 65)
        finally:
            if child.is_alive():
                child.kill()
                child.join()
            child.close()
        with write(path, OWNER, owner.clock) as tx:
            receipt = Journal(tx.db).receipt(request)
            assert receipt is not None and receipt.respondent == APPROVER and receipt.group == TEAM
            return receipt

    decision = crash("decision")
    check(decision.consumed is None and owner.status(ticket)["state"] == "approved")
    try:
        owner.decide(ticket.identifier, APPROVER, request.fingerprint, Outcome.APPROVED, 120)
    except Refused:
        pass
    else:
        raise AssertionError("Replayed decision")
    check(crash("uncommitted") == decision)
    check(owner.status(ticket)["state"] == "approved")
    consumed = crash("committed")
    check(consumed == replace(decision, consumed=100))
    for answer in (owner.request(inv), owner.fulfill(ticket), owner.reconcile(ticket)):
        check(answer["state"] == "reconcile" and answer["reference"] is None)
    check(not resource.attempts and not resource.effects)

    # An interrupted notice gets a new claim for the same delivery. It cannot
    # release or repeat the grantor's unresolved effect.
    retry = delivery.Notifications(notices, directory)
    check(retry.submit(OWNER, event, 101) == ticket.identifier)
    check(retry.claim(101) is None)
    later = retry.claim(131)
    assert (
        later is not None and later.identifier == claim.identifier and later.claim != claim.claim
    )
    check(retry.complete(later, later.identifier, 132) == delivery.State.DELIVERED)
    (notice,) = retry.inbox(REVIEWER, 132, ticket.identifier)
    check(notice.attempts == 2 and notice.state == delivery.State.DELIVERED)
    check(notice.route == claim.route == later.route)
    # A later registration cannot take a queued notice from the old binding.
    stale = replace(event, identifier=uuid4(), created=132)
    retry.submit(OWNER, stale, 132)
    changed = replace(directory, routes={REVIEWER: (uuid4(),)})
    updated = delivery.Notifications(notices, changed)
    check(updated.claim(133) is None)
    (withdrawn,) = updated.inbox(REVIEWER, 133, stale.identifier)
    check(withdrawn.state == delivery.State.REVOKED and withdrawn.attempts == 0)
    resource.now = 132
    check(owner.status(ticket)["state"] == "expired" and not resource.attempts)
    with write(path, OWNER, owner.clock) as tx:
        check(Journal(tx.db).receipt(request) == consumed)
        check(tx.db.execute("SELECT count(*) FROM approval_decisions").fetchone()[0] == 1)
        check(tx.db.execute("SELECT count(*) FROM approval_consumptions").fetchone()[0] == 1)


def overlapping(root: Path) -> None:
    """Exercise per-person handoff, scope changes and reauthorization after notice."""
    from domain_notifications import delivery
    from domain_notifications.event import Event, Kind, Severity

    path = root / "decisions.sqlite"
    initialize(path, OWNER)
    resource = Participant()
    other, second_group, audience = uuid4(), uuid4(), uuid4()
    resource.named = frozenset({ACTOR, CONSUMER, other})
    resource.additional = (Group(second_group, frozenset({REVIEWER, other})),)
    owner = resource.grantor(path)
    inv = resource.invocation()
    ticket = inv.ticket
    check(owner.request(inv)["state"] == "pending")
    people = owner.recipients(ticket)
    check(people == tuple(sorted((other, REVIEWER))))
    first = owner.inspect(ticket.identifier, APPROVER)
    check(owner.inspect(ticket.identifier, Respondent(other)) == first)

    notices = root / "notices.sqlite"
    delivery.initialize(notices)
    event = Event(
        ticket.identifier,
        OWNER,
        GENERATION,
        audience,
        Kind.DECISION_REQUESTED,
        Severity.INFO,
        100,
        160,
    )
    versions = {person: (uuid4(),) for person in people}
    directory = delivery.Directory(
        frozenset({delivery.Grant(OWNER, GENERATION, audience, frozenset({event.kind}))}),
        versions,
        {audience: frozenset(people)},
    )
    queue = delivery.Notifications(notices, directory)
    for _ in range(2):
        check(queue.submit(OWNER, event, 100) == ticket.identifier)
    delivered: list[UUID] = []

    def send(item: delivery.Delivery) -> UUID:
        check(item.recipient in owner.recipients(ticket))
        check(item.route == versions[item.recipient][0])
        if item.recipient == REVIEWER:
            raise ConnectionError
        delivered.append(item.recipient)
        return item.identifier

    check(queue.attempt(event, REVIEWER, send, owner.clock) == delivery.State.PENDING)
    for _ in range(2):
        check(queue.attempt(event, other, send, owner.clock) == delivery.State.DELIVERED)
    check(delivered == [other])
    resource.offline = frozenset({REVIEWER})
    check(owner.recipients(ticket) == (other,))
    resource.named = frozenset()
    resource.additional = ()
    check(not owner.recipients(ticket) and owner.status(ticket)["state"] == "blocked")
    try:
        owner.decide(
            ticket.identifier, Respondent(other), first.fingerprint, Outcome.APPROVED, 120
        )
    except ValueError:
        pass
    else:
        raise AssertionError("Former reviewer authorized")
    resource.offline = frozenset()
    check(owner.recipients(ticket) == (REVIEWER,))
    approve(owner, inv)
    check(not owner.recipients(ticket))
    check(owner.fulfill(ticket)["state"] == "active" and resource.attempts == [inv])


def owner_contract(root: Path) -> None:
    """Use distinct synthetic assignments for each connection without changing the test account."""
    path = root / "owner.sqlite"
    initialize(path, OWNER)
    resource = Participant()
    grantor = resource.grantor(path)
    inv = resource.invocation()
    ticket = inv.ticket.identifier
    uid = os.geteuid()
    peers = Channels(CALLER.route, uid + 1, uid + 2, ((uid + 3, COLLECTOR),))
    duties = Duties(CALLER.route, frozenset(), frozenset({TEAM}))

    def unused(*_: object) -> Message:
        raise AssertionError("Unexpected operation")

    def exchange_one(roles: Channels, packet: Message, agent: bool = False) -> Message:
        endpoint = Endpoint(
            roles,
            grantor,
            lambda: roles,
            lambda _: User(REVIEWER, agent),
            unused,
            lambda request: check_coverage(
                grantor, duties, request, lambda person, _uid: person == REVIEWER
            ),
            lookup=lambda person: User(person, agent),
        )
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with left, right:
            left.settimeout(3)
            right.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            left.sendall(encode(packet))
            endpoint.serve(right)
            return decode(left.recv(16385))

    publisher = replace(peers, publisher=uid)
    portal = replace(peers, collectors=((uid, COLLECTOR),))
    packet = CALLER.request(ticket, inv.offer, CONSUMER, dict(inv.terms))
    check(mapping(exchange_one(publisher, packet)["result"])["state"] == "pending")
    check(exchange_one(peers, query("list")) == {"version": 1, "error": "refused"})
    check(exchange_one(peers, query("list"), True)["pending"] == [str(ticket)])
    group = Group(TEAM, frozenset({REVIEWER}))
    roster = Roster(
        duties,
        frozenset({(REVIEWER, 1001)}),
        frozenset({group}),
        group.members,
        proposed=True,
        agents=group.members,
    )

    projection: Message = {
        "version": 1,
        "command": "check-reviewers",
        "projection": json.loads(roster.encode(uuid4().bytes)),
    }
    system = replace(peers, system=uid)
    check(exchange_one(system, projection)["covered"] is True)

    def channel_check(observed: Roster) -> bool:
        proposal = dict(projection, projection=json.loads(observed.encode(uuid4().bytes)))
        return (
            check_coverage(
                grantor, duties, proposal, lambda _person, _uid: True, agents_only=True
            )["covered"]
            is True
        )

    check(channel_check(roster))
    check(not channel_check(replace(roster, agents=frozenset())))
    inbox: Message = {
        "version": 2,
        "target": CALLER.route.target,
        "resource": CALLER.route.resource,
        "owner": str(OWNER),
        "challenge": str(uuid4()),
        "individual": str(REVIEWER),
    }
    notice = inbox | {"command": "agent-notice"}
    check(exchange_one(system, notice) == {"version": 1, "error": "refused"})
    check(
        exchange_one(system, notice, True)
        == inbox | {"pending": {"id": str(ticket), "created": 100, "expires": 160}}
    )
    show = query("show", str(ticket), individual=str(REVIEWER))
    request = inspection(exchange_one(portal, show))
    choice = query("approve", str(ticket), request.fingerprint, 120, individual=str(REVIEWER))
    check(exchange_one(portal, choice)["individual"] == str(REVIEWER))
    inbox["challenge"] = str(uuid4())
    check(
        exchange_one(system, inbox | {"command": "agent-notice"}, True)
        == inbox | {"pending": None}
    )
    check(exchange_one(peers, choice, True) == {"version": 1, "error": "refused"})
    reply = grantor.fulfill(inv.ticket)
    check(reply["state"] == "active" and resource.attempts == [inv])
    check(mapping(exchange_one(publisher, CALLER.query("status", ticket))["result"]) == reply)


if __name__ == "__main__":
    check(Path(domain_delegation.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()))
    if sys.argv[1:] == ["--interruption"]:
        with TemporaryDirectory() as folder:
            interrupted(Path(folder).resolve())
        with TemporaryDirectory() as folder:
            overlapping(Path(folder).resolve())
        print("Independent approval recovery verified")
        raise SystemExit
    with TemporaryDirectory() as folder:
        owner_contract(Path(folder).resolve())
    for kind in ("once", "lease", "durable"):
        for direct in (True, False):
            with TemporaryDirectory() as folder:
                installed(Path(folder).resolve(), kind, direct)
    print("Installed grantor contract verified")
