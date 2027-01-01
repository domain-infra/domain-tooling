"""Verify subscription persistence, identity, expiry, replay and delivery boundaries."""

import os
import sqlite3
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import pytest
from domain_config.statements import Signer, Verifier
from domain_health import Assessment, Policy, Record, Status, encode
from domain_health.monitor import ROLE, Access, Sample, Subscription
from domain_health.signed import Channel
from domain_records import Record as Envelope
from domain_records import publish
from domain_records.state import transaction

pytestmark = pytest.mark.usefixtures("signature_boundary")
ENTITY = UUID(int=130)
POLICY = Policy(ENTITY, "a" * 40, 90, 30, 5)
HEALTHY = Record(POLICY, Assessment(100, Status.HEALTHY, "ready"))


class Source:
    def __init__(self, root: Path):
        key = root / "publisher.pub"
        key.write_bytes(b"fixture")
        self.verifier = Verifier(key, Path("/tools/synthetic"))
        self.channel = Channel("example", ENTITY, self.verifier, 600)
        self.wire = b""
        self.offline = False
        self.subscription = Subscription(root / "watch")
        self.subscription.create(self.channel)

    def create(self, key: str, wire: bytes) -> None:
        self.wire = wire

    def read(self, key: str, limit: int) -> bytes:
        if self.offline:
            raise OSError("private transport failure")
        return self.wire[: limit + 1]

    def write(self, sequence: int, record: Record = HEALTHY, *, issued: int = 100) -> None:
        publisher = Signer(self.verifier.public, self.verifier.tool)
        envelope = Envelope(sequence, issued, issued + 600, encode(record))
        publish(self, self.channel.stream, envelope, publisher, now=issued, lifetime=600)

    def poll(self, when: int = 100) -> Sample:
        return Subscription(self.subscription.path).poll(self.channel, self, now=when)

    def drain(self) -> list[str]:
        events: list[str] = []
        while event := self.subscription.next():
            events.append(event.kind)
            assert self.subscription.next() == event
            self.subscription.acknowledge(event.id)
        return events


@pytest.fixture
def source(tmp_path: Path) -> Source:
    return Source(tmp_path)


def test_time_passes_without_new_sequence(source: Source):
    source.write(3)
    assert source.poll() == Sample(Access.READABLE, Status.HEALTHY, 3, 1)
    assert source.poll(135).queued == 1
    assert source.poll(136) == Sample(Access.READABLE, Status.STALE, 3, 2)
    assert source.poll(699).queued == 2
    assert source.poll(700) == Sample(Access.REFUSED, None, 3, 3)
    assert source.drain() == ["healthy", "stale", "record-refused"]
    with pytest.raises(ValueError):
        source.poll(699)


def test_storage_failure_does_not_change_service_health(source: Source):
    source.write(1)
    source.poll()
    source.offline = True
    assert source.poll(105) == source.poll(106) == Sample(Access.UNAVAILABLE, None, 1, 2)
    source.offline = False
    assert source.poll(110) == Sample(Access.READABLE, Status.HEALTHY, 1, 3)
    assert source.drain() == ["healthy", "storage-unavailable", "storage-restored"]
    source.wire = b"private garbage"
    assert source.poll(111) == Sample(Access.REFUSED, None, 1, 1)
    source.write(2, Record(POLICY, Assessment(111, Status.UNHEALTHY, "failed")), issued=111)
    assert source.poll(111).queued == 3
    assert source.drain() == ["record-refused", "record-restored", "unhealthy"]


@pytest.mark.parametrize(
    ("sequence", "issued", "record"),
    [
        (2, 100, HEALTHY),
        (3, 101, HEALTHY),
        (3, 100, Record(POLICY, Assessment(100, Status.UNHEALTHY, "other"))),
        (4, 101, Record(POLICY)),
        (4, 101, Record(replace(POLICY, cadence=15))),
        (4, 101, Record(replace(POLICY, deployed_at=99))),
        (4, 101, Record(POLICY, Assessment(99, Status.HEALTHY, "old"))),
    ],
)
def test_refuse_rollback_and_conflicts(source: Source, sequence: int, issued: int, record: Record):
    source.write(3)
    source.poll()
    source.write(sequence, record, issued=issued)
    assert source.poll(101) == Sample(Access.REFUSED, None, 3, 2)
    source.write(5, Record(replace(POLICY, deployed_at=102)), issued=102)
    assert source.poll(102) == Sample(Access.READABLE, Status.UNKNOWN, 5, 4)
    assert source.drain() == ["healthy", "record-refused", "record-restored", "unknown"]


def test_private_selection_and_idempotent_read(source: Source):
    sub = source.subscription
    assert sub.select(frozenset(["degraded"])) == ["degraded"]
    source.write(1)
    assert source.poll().queued == 0
    source.write(3, Record(POLICY, Assessment(105, Status.DEGRADED, "limited")), issued=105)
    assert source.poll(105).queued == 1
    event = sub.next()
    assert event and event.kind == "degraded" and event.sequence == 3
    with pytest.raises(ValueError):
        sub.acknowledge(UUID(int=0))
    assert sub.select(frozenset()) == []
    assert source.poll(141).queued == 1
    with pytest.raises(ValueError):
        sub.select(frozenset(["unrecognized"]))
    assert sub.next() == event
    sub.acknowledge(event.id)
    with pytest.raises(ValueError):
        sub.acknowledge(event.id)
    assert sub.next() is None


def test_channel_pin_and_reader_state(source: Source):
    sub = source.subscription
    source.write(1)
    for channel in (
        replace(source.channel, domain="elsewhere"),
        replace(source.channel, entity=UUID(int=20)),
        replace(source.channel, retention=601),
    ):
        with pytest.raises(ValueError):
            sub.poll(channel, source, now=100)
    source.verifier.public.write_bytes(b"replaced")
    with pytest.raises(ValueError):
        source.poll()
    assert sub.next() is None
    with pytest.raises(FileExistsError):
        sub.create(source.channel)
    with pytest.raises(ValueError), transaction(sub.path, 1):
        pytest.fail("wrong database purpose")
    sub.path.chmod(0o640)
    with pytest.raises(ValueError):
        sub.next()
    sub.path.chmod(0o600)
    os.link(sub.path, sub.path.with_suffix(".alias"))
    with pytest.raises(ValueError):
        sub.next()


def test_refuse_missing_symlink_and_shared_parent(source: Source, tmp_path: Path):
    sub = Subscription(tmp_path / "absent")
    with pytest.raises(FileNotFoundError):
        sub.next()
    assert not sub.path.exists()
    alias = Subscription(tmp_path / "symlink")
    alias.path.symlink_to(source.subscription.path)
    with pytest.raises(OSError):
        alias.next()
    tmp_path.chmod(0o750)
    with pytest.raises(ValueError):
        sub.create(source.channel)
    assert not sub.path.exists()


def test_atomic_failure_and_ordered_ack(source: Source):
    sub = source.subscription
    with transaction(sub.path, ROLE) as db:
        db.execute("""CREATE TRIGGER inject BEFORE INSERT ON pending BEGIN
            SELECT RAISE(ABORT,'fixture refusal'); END""")
    source.write(1)
    with pytest.raises(sqlite3.IntegrityError):
        source.poll()
    assert sub.next() is None
    with transaction(sub.path, ROLE) as db:
        db.execute("DROP TRIGGER inject")
    assert source.poll().queued == 1
    assert source.poll(150).queued == 2
    with transaction(sub.path, ROLE) as db:
        tail = UUID(db.execute("SELECT id FROM pending ORDER BY rowid DESC").fetchone()[0])
    with pytest.raises(ValueError):
        sub.acknowledge(tail)
    assert source.drain() == ["healthy", "stale"]
