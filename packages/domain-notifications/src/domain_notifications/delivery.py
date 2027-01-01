"""Durable delivery to the original authorized route versions, with bounded failover."""

import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from uuid import UUID, uuid4, uuid5

from domain_config.statements import check as require
from domain_records.state import transaction

from domain_notifications.event import Event, Kind, Severity, clock, valid

ROLE = 0x4E4F5432
HISTORY = 7 * 86400
LEASE = 30
RETRIES = 2


class State(StrEnum):
    PENDING = "pending"
    DELIVERING = "delivering"
    DELIVERED = "delivered"
    FAILED = "failed"
    REVOKED = "revoked"
    EXPIRED = "expired"


@dataclass(frozen=True)
class Grant:
    issuer: UUID
    subject: UUID
    audience: UUID
    kinds: frozenset[Kind]


@dataclass(frozen=True)
class Directory:
    grants: frozenset[Grant]
    routes: Mapping[UUID, tuple[UUID, ...]]
    groups: Mapping[UUID, frozenset[UUID]]

    def __post_init__(self) -> None:
        require(not self.routes.keys() & self.groups.keys())
        versions: set[UUID] = set()
        for user, allowed in self.routes.items():
            valid(user)
            require(type(allowed) is tuple and bool(allowed))
            for route in allowed:
                valid(route)
                require(route not in versions)
                versions.add(route)
        for group, members in self.groups.items():
            valid(group)
            require(bool(members) and members <= self.routes.keys())
        for grant in self.grants:
            valid(grant.issuer)
            valid(grant.subject)
            valid(grant.audience)
            require(bool(grant.kinds) and all(type(k) is Kind for k in grant.kinds))

    def audience(self, event: Event) -> frozenset[UUID]:
        if not any(
            (g.issuer, g.subject, g.audience) == (event.issuer, event.subject, event.audience)
            and event.kind in g.kinds
            for g in self.grants
        ):
            return frozenset()
        if event.audience in self.routes:
            return frozenset({event.audience})
        return self.groups.get(event.audience, frozenset())


@dataclass(frozen=True)
class Notice:
    """Only the bound route receives this minimal handoff. No content or credentials."""

    identifier: UUID
    recipient: UUID
    route: UUID
    kind: Kind
    severity: Severity
    expires: int


@dataclass(frozen=True)
class Delivery:
    identifier: UUID
    event: Event
    recipient: UUID
    route: UUID
    attempt: int
    claim: UUID


@dataclass(frozen=True)
class Receipt:
    event: Event
    route: UUID | None
    attempts: int
    state: State


def reference(event: Event) -> str:
    return str(uuid5(event.issuer, str(event.identifier)))


def initialize(path: Path) -> None:
    with transaction(path, ROLE, create=True) as db:
        db.execute("""CREATE TABLE events(id TEXT NOT NULL, issuer TEXT NOT NULL,
            subject TEXT NOT NULL, audience TEXT NOT NULL, kind TEXT NOT NULL,
            severity TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, reference TEXT PRIMARY KEY) STRICT""")
        db.execute("""CREATE TABLE deliveries(event TEXT NOT NULL, user TEXT NOT NULL,
            routes TEXT NOT NULL, cursor INTEGER NOT NULL, attempt INTEGER NOT NULL, state TEXT NOT NULL, due INTEGER NOT NULL,
            claim TEXT, PRIMARY KEY(event,user)) STRICT""")
        db.execute("CREATE INDEX ready ON deliveries(state,due)")


def decode(routes: str) -> tuple[UUID, ...]:
    return tuple(UUID(value) for value in routes.split(","))


def receipt(row: sqlite3.Row) -> Receipt:
    cursor = int(row["cursor"])
    route = decode(row["routes"])[(cursor - 1) // RETRIES] if cursor else None
    return Receipt(Event.restore(*tuple(row)[:8]), route, int(row["attempt"]), State(row["state"]))


@dataclass(frozen=True)
class Notifications:
    path: Path
    directory: Directory

    def submit(self, caller: UUID, event: Event, now: int) -> UUID:
        clock(now)
        require(caller == event.issuer and event.created <= now < event.expires)
        members = self.directory.audience(event)
        require(bool(members))
        with transaction(self.path, ROLE) as db:
            db.execute(
                "DELETE FROM deliveries WHERE event IN (SELECT reference FROM events WHERE expires<=?)",
                (now - HISTORY,),
            )
            db.execute("DELETE FROM events WHERE expires<=?", (now - HISTORY,))
            row = db.execute(
                "SELECT * FROM events WHERE reference=?", (reference(event),)
            ).fetchone()
            if row:
                require(tuple(row)[:8] == event.fields())
                return event.identifier
            db.execute(
                "INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?)", (*event.fields(), reference(event))
            )
            for user in sorted(members):
                routes = ",".join(map(str, self.directory.routes[user]))
                db.execute(
                    "INSERT INTO deliveries VALUES(?,?,?,0,0,?,?,NULL)",
                    (reference(event), str(user), routes, State.PENDING, now),
                )
            return event.identifier

    def inbox(self, user: UUID, now: int, identifier: UUID | None = None) -> list[Receipt]:
        clock(now)
        require(user in self.directory.routes)
        key = str(identifier) if identifier else None
        with transaction(self.path, ROLE) as db:
            self._expire(db, now)
            rows = db.execute(
                """SELECT e.*,d.routes,d.cursor,d.attempt,d.state FROM events e
             JOIN deliveries d ON e.reference=d.event WHERE user=? AND (? IS NULL OR e.id=?)
             ORDER BY created DESC,e.rowid DESC LIMIT 16""",
                (str(user), key, key),
            )
            result = [receipt(row) for row in rows]
            return [r for r in result if user in self.directory.audience(r.event)]

    @staticmethod
    def _expire(db: sqlite3.Connection, now: int) -> None:
        db.execute(
            """UPDATE deliveries SET state='expired',claim=NULL
            WHERE state IN ('pending','delivering') AND
            event IN (SELECT reference FROM events WHERE expires<=?)""",
            (now,),
        )

    def claim(self, now: int, *, target: tuple[Event, UUID] | None = None) -> Delivery | None:
        """Limit a scoped collector to its own event and recipient, including revocations."""
        clock(now)
        key_filter = reference(target[0]) if target else None
        user_filter = str(target[1]) if target else None
        with transaction(self.path, ROLE) as db:
            self._expire(db, now)
            for row in db.execute(
                """SELECT e.*,d.routes,d.cursor,d.attempt,d.user FROM events e
                JOIN deliveries d ON d.event=e.reference WHERE state IN ('pending','delivering')
                AND (? IS NULL OR (d.event=? AND d.user=?))
                AND due<=? AND e.created<=? AND NOT EXISTS (
                    SELECT 1 FROM deliveries prior JOIN events origin ON prior.event=origin.reference
                    WHERE prior.user=d.user AND origin.subject=e.subject AND origin.issuer=e.issuer
                    AND prior.state IN ('pending','delivering') AND prior.rowid<d.rowid)
                    ORDER BY due,d.rowid LIMIT 64""",
                (key_filter, key_filter, user_filter, now, now),
            ).fetchall():
                event = Event.restore(*tuple(row)[:8])
                user = UUID(row["user"])
                require(target is None or target == (event, user))
                attempt = int(row["attempt"])
                order = decode(row["routes"])
                cursor = int(row["cursor"])
                key = (row["reference"], row["user"])
                # A skipped, withdrawn route costs no attempts. Never introduce
                # a newly enrolled destination into a pending delivery.
                eligible: set[UUID] = (
                    set(self.directory.routes[user])
                    if user in self.directory.audience(event)
                    else set()
                )
                limit = len(order) * RETRIES
                exhausted = cursor == limit
                while cursor < limit and order[cursor // RETRIES] not in eligible:
                    cursor = (cursor // RETRIES + 1) * RETRIES
                if cursor >= limit:
                    outcome = (
                        State.FAILED if exhausted and order[-1] in eligible else State.REVOKED
                    )
                    db.execute(
                        "UPDATE deliveries SET state=?,claim=NULL WHERE event=? AND user=?",
                        (outcome, *key),
                    )
                    continue
                route = order[cursor // RETRIES]
                claim = uuid4()
                db.execute(
                    """UPDATE deliveries SET state='delivering',attempt=attempt+1,cursor=?,
                       due=?,claim=? WHERE event=? AND user=?""",
                    (cursor + 1, now + LEASE, str(claim), *key),
                )
                return Delivery(
                    uuid5(UUID(reference(event)), str(user)),
                    event,
                    user,
                    route,
                    attempt + 1,
                    claim,
                )
        return None

    def complete(self, item: Delivery, ack: UUID | None, now: int) -> State:
        clock(now)
        with transaction(self.path, ROLE) as db:
            key = (reference(item.event), str(item.recipient), str(item.claim))
            row = db.execute(
                """SELECT e.*,d.routes,d.cursor,d.attempt,d.due FROM deliveries d JOIN events e ON d.event=e.reference WHERE d.event=? AND d.user=?
                AND claim=? AND state='delivering'""",
                key,
            ).fetchone()
            if row is None:
                raise ValueError("Claim unavailable")
            require(row["attempt"] == item.attempt and row["due"] - LEASE <= now < row["due"])
            require(tuple(row)[:8] == item.event.fields())
            require(item.identifier == uuid5(UUID(reference(item.event)), str(item.recipient)))
            cursor = int(row["cursor"])
            order = decode(row["routes"])
            require(cursor > 0 and item.route == order[(cursor - 1) // RETRIES])
            if now >= item.event.expires:
                state = State.EXPIRED
            elif ack == item.identifier:
                state = State.DELIVERED
            elif cursor >= RETRIES * len(order):
                state = State.FAILED
            else:
                state = State.PENDING
            db.execute(
                """UPDATE deliveries SET state=?,due=?,claim=NULL
                WHERE event=? AND user=? AND claim=?""",
                (state, now + 2 ** min(item.attempt, 5), *key),
            )
            return state

    def attempt(
        self, event: Event, user: UUID, send: Callable[[Delivery], UUID], now: Callable[[], int]
    ) -> State | None:
        """Try exactly one original recipient. Later group additions have no queued row."""
        require(user in self.directory.audience(event))
        item = self.claim(now(), target=(event, user))
        if item is None:
            with transaction(self.path, ROLE) as db:
                row = db.execute(
                    """SELECT e.*,d.state FROM events e JOIN deliveries d ON e.reference=d.event
                       WHERE d.event=? AND d.user=?""",
                    (reference(event), str(user)),
                ).fetchone()
                if row is None:
                    return None
                require(tuple(row)[:8] == event.fields())
                return State(row["state"])
        try:
            ack = send(item)
        except Exception:
            ack = None
        return self.complete(item, ack, now())

    def deliver(
        self, send: Callable[[Notice], UUID | None], now: Callable[[], int]
    ) -> State | None:
        item = self.claim(now())
        if not item:
            return None
        try:
            ack = send(
                Notice(
                    item.identifier,
                    item.recipient,
                    item.route,
                    item.event.kind,
                    item.event.severity,
                    item.event.expires,
                )
            )
        except Exception:
            ack = None
        return self.complete(item, ack, now())
