"""Private, owner-bound requests and audit transitions for delegated operations."""

import hashlib
import sqlite3
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from uuid import UUID

from domain_approvals import Request, Value, canonical, identity, instant
from domain_approvals.journal import STATEMENTS as DECISIONS
from domain_approvals.journal import Journal
from domain_records.state import transaction

from domain_delegation import Caller, Invocation, Operation, Route, Ticket, decode, encode
from domain_delegation.schema import Message, check, key, mapping, name, validate_result

ROLE = 0x44474C32
SCHEMA = (
    *DECISIONS,
    "CREATE TABLE authority(slot INTEGER PRIMARY KEY CHECK(slot=1), owner TEXT NOT NULL, observed INTEGER NOT NULL) STRICT",
    """CREATE TABLE requests(
        id TEXT PRIMARY KEY, statement BLOB NOT NULL, created INTEGER NOT NULL,
        expires INTEGER NOT NULL, fingerprint TEXT NOT NULL, state TEXT NOT NULL,
        reference TEXT UNIQUE, deadline INTEGER, purpose TEXT
    ) STRICT""",
    """CREATE TABLE transitions(
        sequence INTEGER PRIMARY KEY, request_id TEXT NOT NULL,
        observed INTEGER NOT NULL, state TEXT NOT NULL, actor TEXT
    ) STRICT""",
)


class State(StrEnum):
    PENDING = "pending"
    BLOCKED = "blocked"
    APPROVED = "approved"
    RECONCILE = "reconcile"
    ACTIVE = "active"
    REVOKED = "revoked"
    DENIED = "denied"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


def initialize(path: Path, owner: UUID) -> None:
    """Create explicitly during enrollment. Ordinary transactions never create state."""
    identity(owner)
    with transaction(path, ROLE, create=True) as db:
        for sql in SCHEMA:
            db.execute(sql)
        db.execute("INSERT INTO authority VALUES (1,?,0)", (str(owner),))


def statement(inv: Invocation) -> bytes:
    ticket = inv.ticket
    data = ticket.caller.request(ticket.identifier, inv.offer, inv.consumer, dict(inv.terms))
    check(inv.offer.bind(dict(inv.terms)) == inv.terms)
    return encode({"request": data, "offer": inv.offer.describe()})


def restore(raw: bytes) -> Invocation:
    snapshot = decode(raw)
    packet = mapping(snapshot["request"])
    route = Route(
        key(packet["owner"]),
        key(packet["generation"]),
        name(packet["resource"]),
        name(packet["target"]),
    )
    ticket = Ticket(Caller(route, key(packet["identity"])), key(packet["id"]))
    offer = Operation(mapping(snapshot["offer"]))
    inv = Invocation(ticket, key(packet["consumer"]), offer, offer.bind(mapping(packet["terms"])))
    check(statement(inv) == raw)
    return inv


def proposal(inv: Invocation, created: int, expires: int) -> Request:
    caller = inv.ticket.caller
    offer = inv.offer.describe()
    terms: dict[str, Value] = dict(inv.terms)
    # Input names cannot contain underscores. The owner supplies this whole namespace.
    terms.update(
        domain_consumer=str(inv.consumer),
        domain_generation=str(caller.route.generation),
        domain_target=caller.route.target,
        domain_resource=caller.route.resource,
        domain_revision=str(inv.offer.revision),
        domain_lifetime=name(offer["lifetime"]),
        domain_approval=name(offer["approval"]),
        domain_contract=hashlib.sha256(statement(inv)).hexdigest(),
    )
    item = Request(
        inv.ticket.identifier,
        caller.route.owner,
        caller.identity,
        inv.offer.operation,
        created,
        expires,
        tuple(sorted(terms.items())),
    )
    check(len(canonical(item.inspection())) <= 4096)
    return item


@dataclass(frozen=True, slots=True)
class Effect:
    """A typed readback from the resource owner, without an operational credential."""

    reference: UUID
    fingerprint: str
    consumer: UUID
    deadline: int | None
    purpose: str

    def __post_init__(self) -> None:
        identity(self.reference)
        identity(self.consumer)
        if self.deadline is not None:
            instant(self.deadline)
        check(
            self.purpose
            in {"binding", "lease", "enrollment", "service", "repository", "deployment"}
        )
        check((self.purpose == "lease") == (self.deadline is not None))


@dataclass(frozen=True, slots=True)
class Record:
    invocation: Invocation
    request: Request
    state: State
    effect: Effect | None = None
    valid_until: int | None = None

    def result(self) -> Message:
        active = self.effect if self.state == State.ACTIVE else None
        deadline = (
            (self.valid_until or self.request.expires)
            if self.state in (State.PENDING, State.APPROVED, State.BLOCKED)
            else None
        )
        result: Message = {
            "operation": self.request.operation,
            "revision": str(self.invocation.offer.revision),
            "consumer": str(self.invocation.consumer),
            "state": self.state.value,
            "reference": str(active.reference) if active else None,
            "deadline": active.deadline if active else deadline,
            "use": active.purpose if active else None,
        }
        validate_result(result)
        return result


@dataclass(frozen=True, slots=True)
class Ledger:
    db: sqlite3.Connection
    owner: UUID
    now: int

    def lookup(self, identifier: UUID) -> Record | None:
        identity(identifier)
        row = self.db.execute("SELECT * FROM requests WHERE id=?", (str(identifier),)).fetchone()
        if row is None:
            return None
        inv = restore(row["statement"])
        req = proposal(inv, row["created"], row["expires"])
        check(req.identifier == identifier and req.owner == self.owner and req.created <= self.now)
        check(req.fingerprint == row["fingerprint"])
        effect = None
        if row["reference"] is not None:
            effect = Effect(
                key(row["reference"]),
                req.fingerprint,
                inv.consumer,
                row["deadline"],
                row["purpose"],
            )
        state = State(row["state"])
        check(effect is not None or state not in (State.ACTIVE, State.RECONCILE))
        decision = Journal(self.db).receipt(req)
        return Record(inv, req, state, effect, decision.valid_until if decision else None)

    def get(self, ticket: Ticket) -> Record:
        record = self.lookup(ticket.identifier)
        if record is None or record.invocation.ticket != ticket:
            raise ValueError("No matching ticket")
        return record

    def audit(self, item: Record, actor: UUID | None) -> Record:
        self.db.execute(
            "INSERT INTO transitions(request_id,observed,state,actor) VALUES (?,?,?,?)",
            (
                str(item.request.identifier),
                self.now,
                item.state.value,
                str(actor) if actor else None,
            ),
        )
        return item

    def submit(self, inv: Invocation, ttl: int, state: State) -> Record:
        req = proposal(inv, self.now, self.now + ttl)
        check(req.owner == self.owner)
        self.db.execute(
            "INSERT INTO requests VALUES(?,?,?,?,?,?,NULL,NULL,NULL)",
            (
                str(req.identifier),
                statement(inv),
                req.created,
                req.expires,
                req.fingerprint,
                state.value,
            ),
        )
        return self.audit(Record(inv, req, state), req.requester)

    def transition(
        self,
        item: Record,
        state: State,
        *,
        effect: Effect | None = None,
        actor: UUID | None = None,
    ) -> Record:
        if effect is not None:
            check(
                item.effect is None and state == State.RECONCILE and item.state == State.APPROVED
            )
        effect = effect or item.effect
        updated = self.db.execute(
            """UPDATE requests SET state=?, reference=?,deadline=?,purpose=?
            WHERE id=? AND state=? AND fingerprint=?""",
            (
                state.value,
                str(effect.reference) if effect else None,
                effect.deadline if effect else None,
                effect.purpose if effect else None,
                str(item.request.identifier),
                item.state.value,
                item.request.fingerprint,
            ),
        )
        check(updated.rowcount == 1)
        return self.audit(replace(item, state=state, effect=effect), actor)


@contextmanager
def write(path: Path, owner: UUID, clock: Callable[[], int]) -> Generator[Ledger]:
    with transaction(path, ROLE) as db:
        now = clock()
        instant(now)
        update = db.execute(
            "UPDATE authority SET observed=? WHERE slot=1 AND owner=? AND observed<=?",
            (now, str(owner), now),
        )
        check(update.rowcount == 1)
        yield Ledger(db, owner, now)
