"""One independent subscription per authorized reader and signed health stream."""

import sqlite3
from dataclasses import dataclass
from enum import StrEnum
from hashlib import sha256
from pathlib import Path
from uuid import UUID, uuid4

from domain_config import read
from domain_config.statements import positive
from domain_records import Reader
from domain_records.state import transaction

from domain_health.records import Record, Status, decode, encode, require, seconds
from domain_health.signed import Channel, Observation
from domain_health.storage import Unavailable

ROLE = 0x484C5448


class Access(StrEnum):
    READABLE = "readable"
    UNAVAILABLE = "storage-unavailable"
    REFUSED = "record-refused"


TRANSITIONS = frozenset(
    [
        *(s.value for s in Status),
        "storage-restored",
        "record-restored",
        Access.UNAVAILABLE.value,
        Access.REFUSED.value,
    ]
)


@dataclass(frozen=True)
class Sample:
    access: Access
    status: Status | None
    sequence: int
    queued: int


@dataclass(frozen=True)
class Transition:
    id: UUID
    kind: str
    observed: int
    sequence: int


def _scope(channel: Channel) -> tuple[str, bytes, int]:
    require(positive(channel.retention) and channel.entity.int != 0)
    return (
        channel.stream.current(),
        sha256(read(channel.publisher.public)).digest(),
        channel.retention,
    )


def _forward(previous: Record, current: Record) -> bool:
    if current == previous:
        return True
    last = previous.latest.assessed_at if previous.latest else previous.policy.deployed_at
    if current.policy != previous.policy:
        return current.policy.deployed_at > last
    return current.latest is not None and (
        previous.latest is None or current.latest.assessed_at > last
    )


def _sample(channel: Channel, source: Reader, row: sqlite3.Row, now: int) -> Observation | Access:
    sequence: int = row["sequence"]
    try:
        # An identical publication can become stale purely by passage of time.
        item = channel.receive(source, after=max(0, sequence - 1), now=now)
        if sequence:
            previous = decode(row["record"], channel.entity)
            require(_forward(previous, item.record))
            require(item.issued >= row["issued"])
            require(
                item.sequence > sequence
                or (item.record == previous and item.issued == row["issued"])
            )
        return item
    except (Unavailable, OSError):
        return Access.UNAVAILABLE
    except (ValueError, TypeError, KeyError, RecursionError):
        return Access.REFUSED


def _selected(db: sqlite3.Connection, kinds: frozenset[str]) -> None:
    require(kinds <= TRANSITIONS)
    db.execute("DELETE FROM selected")
    db.executemany("INSERT INTO selected VALUES(?)", [(k,) for k in sorted(kinds)])


@dataclass(frozen=True)
class Subscription:
    path: Path

    def create(self, channel: Channel, kinds: frozenset[str] = TRANSITIONS) -> None:
        scope = _scope(channel)
        require(kinds <= TRANSITIONS)
        with transaction(self.path, ROLE, create=True) as db:
            db.execute("""CREATE TABLE monitor(stream TEXT, publisher BLOB, lifetime INTEGER,
               checked INTEGER, access TEXT, status TEXT, sequence INTEGER, issued INTEGER, record BLOB) STRICT""")
            db.execute("INSERT INTO monitor VALUES(?,?,?,0,NULL,NULL,0,0,NULL)", scope)
            db.execute("CREATE TABLE selected(kind TEXT PRIMARY KEY) STRICT")
            db.execute("""CREATE TABLE pending(id TEXT PRIMARY KEY, kind TEXT NOT NULL,
              observed INTEGER NOT NULL, sequence INTEGER NOT NULL) STRICT""")
            _selected(db, kinds)

    def select(self, kinds: frozenset[str] | None = None) -> list[str]:
        with transaction(self.path, ROLE) as db:
            if kinds is not None:
                _selected(db, kinds)
            return [row[0] for row in db.execute("SELECT kind FROM selected ORDER BY kind")]

    def poll(self, channel: Channel, source: Reader, *, now: int) -> Sample:
        seconds(now)
        with transaction(self.path, ROLE) as db:
            row = db.execute("SELECT * FROM monitor").fetchone()
            scope = _scope(channel)
            require(tuple(row[:3]) == scope and now >= row["checked"])
            item = _sample(channel, source, row, now)
            require(_scope(channel) == scope)
            changes: list[str] = []
            old = row["access"]
            sequence: int = row["sequence"]
            status: Status | None = None
            if isinstance(item, Access):
                access = item
                if old != access:
                    changes.append(access.value)
            else:
                access = Access.READABLE
                sequence, status = item.sequence, item.status
                if old and old != access:
                    changes.append(
                        "storage-restored" if old == Access.UNAVAILABLE else "record-restored"
                    )
                if row["status"] != status:
                    changes.append(status.value)
                db.execute(
                    "UPDATE monitor SET sequence=?,issued=?,record=?,status=?",
                    (sequence, item.issued, encode(item.record), status),
                )
            db.execute("UPDATE monitor SET checked=?,access=?", (now, access))
            for kind in changes:
                db.execute(
                    """INSERT INTO pending SELECT ?,kind,?,? FROM selected WHERE kind=?""",
                    (str(uuid4()), now, sequence, kind),
                )
            queued: int = db.execute("SELECT count(*) FROM pending").fetchone()[0]
            return Sample(access, status, sequence, queued)

    def next(self) -> Transition | None:
        with transaction(self.path, ROLE) as db:
            row = db.execute("SELECT * FROM pending ORDER BY rowid LIMIT 1").fetchone()
            return Transition(UUID(row[0]), row[1], row[2], row[3]) if row else None

    def acknowledge(self, event: UUID) -> None:
        with transaction(self.path, ROLE) as db:
            result = db.execute(
                """DELETE FROM pending WHERE id=? AND
                rowid=(SELECT min(rowid) FROM pending)""",
                (str(event),),
            )
            require(result.rowcount == 1)
