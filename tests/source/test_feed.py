"""Verify authenticated audience streams and independent consumer boundaries."""

from dataclasses import asdict, replace
from pathlib import Path
from uuid import UUID

import pytest
from domain_config.statements import Signer, Verifier
from domain_notifications import delivery
from domain_notifications.delivery import Directory, Grant, Notice, Notifications, State
from domain_notifications.event import Event, Kind, Severity
from domain_notifications.feed import Feed, payload
from domain_records import Record, publish

pytestmark = pytest.mark.usefixtures("signature_boundary")
ISSUER, OTHER, USER, ENTITY, TEAM = [UUID(int=n) for n in range(1, 6)]
EVENT = Event(UUID(int=10), ISSUER, ENTITY, TEAM, Kind.DEGRADED, Severity.WARNING, 100, 200)
FEED = Feed("example", ISSUER, TEAM)
RULE = Grant(ISSUER, ENTITY, TEAM, frozenset({Kind.DEGRADED}))
TOOL = Path("/tools/synthetic")
SIGNER = Signer(Path("/issuer"), TOOL)
KEY = Verifier(SIGNER.key, TOOL)


class Object:
    data: bytes | None = None

    def read(self, key: str, limit: int) -> bytes:
        if self.data is None:
            raise OSError
        return self.data[: limit + 1]

    def create(self, key: str, wire: bytes) -> None:
        if self.data is not None:
            raise FileExistsError
        self.data = wire


def consumer(root: Path) -> Notifications:
    path = root / "delivery.db"
    delivery.initialize(path)
    grants = frozenset({RULE, replace(RULE, issuer=OTHER)})
    return Notifications(
        path, Directory(grants, {USER: (UUID(int=90),)}, {TEAM: frozenset({USER})})
    )


def test_no_consumer_or_delivery_needed_at_publication(tmp_path: Path):
    store = Object()
    key = FEED.publish(store, EVENT, SIGNER, sequence=3, now=100)
    assert key == FEED.stream.path(3)
    assert not list(tmp_path.iterdir())
    with pytest.raises(FileExistsError):
        FEED.publish(store, EVENT, SIGNER, sequence=3, now=100)
    with pytest.raises(ValueError):
        FEED.publish(Object(), replace(EVENT, audience=USER), SIGNER, sequence=4, now=100)
    service = consumer(tmp_path)
    for _ in range(2):
        event = FEED.receive(store, KEY, sequence=3, after=1, now=120)
        assert event == EVENT
        service.submit(ISSUER, event, 120)
    sent: list[Notice] = []

    def send(notice: Notice):
        sent.append(notice)
        return notice.identifier

    assert service.deliver(send, lambda: 121) == State.DELIVERED
    assert service.deliver(send, lambda: 122) is None
    assert len(sent) == 1 and set(asdict(sent[0])) == {
        "identifier",
        "recipient",
        "route",
        "expires",
        "kind",
        "severity",
    }
    assert service.inbox(USER, 122)[0].state == State.DELIVERED


def test_reject_foreign_authority_replay_and_confused_audience():
    store = Object()
    FEED.publish(store, EVENT, SIGNER, sequence=3, now=100)
    for feed, key, seq, after, now in (
        (replace(FEED, domain="other"), KEY, 3, 1, 100),
        (replace(FEED, issuer=OTHER), KEY, 3, 1, 100),
        (replace(FEED, audience=USER), KEY, 3, 1, 100),
        (FEED, replace(KEY, public=Path("/other")), 3, 1, 100),
        (FEED, KEY, 2, 1, 100),
        (FEED, KEY, 3, 3, 100),
        (FEED, KEY, 3, 1, 99),
        (FEED, KEY, 3, 1, 200),
    ):
        with pytest.raises(ValueError):
            feed.receive(store, key, sequence=seq, after=after, now=now)
    for data in (
        payload(replace(EVENT, audience=USER)),
        payload(replace(EVENT, issuer=OTHER)),
        payload(EVENT).replace(b'"version":1', b'"version":2'),
        payload(EVENT)[:-1] + b',"z":"private"}',
        b"{}",
    ):
        forged = Object()
        publish(forged, FEED.stream, Record(1, 100, 200, data), SIGNER, now=100, lifetime=100)
        with pytest.raises(ValueError):
            FEED.receive(forged, KEY, sequence=1, after=0, now=101)


def test_issuer_scoping_and_claim_integrity(tmp_path: Path):
    service = consumer(tmp_path)
    for issuer in (ISSUER, OTHER):
        service.submit(issuer, replace(EVENT, issuer=issuer), 100)
    first = service.claim(100)
    second = service.claim(100)
    assert first and second and first.identifier != second.identifier
    for modified in (
        replace(first, identifier=second.identifier),
        replace(first, route=UUID(int=91)),
        replace(first, event=replace(EVENT, severity=Severity.INFO)),
    ):
        with pytest.raises(ValueError):
            service.complete(modified, modified.identifier, 101)
    assert service.complete(first, first.identifier, 101) == State.DELIVERED
    assert service.complete(second, second.identifier, 101) == State.DELIVERED
    assert {item.event.issuer for item in service.inbox(USER, 101)} == {ISSUER, OTHER}


def test_direct_fallback_and_late_publication_deduplicate(tmp_path: Path):
    service = consumer(tmp_path)
    store = Object()
    with pytest.raises(OSError):
        FEED.receive(store, KEY, sequence=1, after=0, now=100)
    service.submit(ISSUER, EVENT, 100)
    sent: list[UUID] = []

    def acknowledge(task: Notice):
        sent.append(task.identifier)
        return task.identifier

    assert service.deliver(acknowledge, lambda: 100) == State.DELIVERED
    FEED.publish(store, EVENT, SIGNER, sequence=1, now=110)
    again = FEED.receive(store, KEY, sequence=1, after=0, now=111)
    service.submit(ISSUER, again, 111)
    assert service.deliver(acknowledge, lambda: 111) is None
    assert len(sent) == 1


def test_revoked_route_cannot_block_another_recipient(tmp_path: Path):
    db = consumer(tmp_path)
    before = Directory(
        db.directory.grants,
        {USER: (UUID(int=90),), OTHER: (UUID(int=92),)},
        {TEAM: frozenset({USER, OTHER})},
    )
    replace(db, directory=before).submit(ISSUER, EVENT, 100)
    updated = replace(
        db,
        directory=Directory(
            db.directory.grants,
            {USER: (UUID(int=91),), OTHER: (UUID(int=92),)},
            {TEAM: frozenset({USER, OTHER})},
        ),
    )
    updated.submit(ISSUER, EVENT, 100)
    item = updated.claim(100)
    assert item and item.recipient == OTHER
    assert updated.claim(101) is None
    assert updated.inbox(USER, 101)[0].state == State.REVOKED
    assert updated.inbox(USER, 101)[0].route is None
