"""Check transport-independent contracts using opaque test signatures and sealed values."""

from dataclasses import replace
from pathlib import Path

import pytest
from domain_config import Invalid
from domain_config import enrollment as e
from domain_config import statements as s
from domain_records import MAX_PAYLOAD, Record, Stream, poll, publish, retrieve, update
from record_store import Memory

TOOL = Path("/tools/synthetic")
PARTICIPANT = s.Signer(Path("/party"), TOOL)
PARTY = s.Verifier(Path("/party"), TOOL)
OWNER = s.Signer(Path("/owner"), TOOL)
DOMAIN = s.Verifier(Path("/owner"), TOOL)
BINDING = e.Binding("example", "1" * 32, "age1" + "a" * 58, ("health.publish",))
STREAM = Stream("example", BINDING.subject, "current", "health")
ITEM = Record(7, 100, 200, b"assessment")


@pytest.fixture(autouse=True)
def boundary(monkeypatch: pytest.MonkeyPatch, signature_boundary: None):
    ciphertext: dict[bytes, bytes] = {}

    def age(tool: Path, args: tuple[str, ...], data: bytes) -> bytes:
        if args == ("-e", "-r", BINDING.recipient):
            token = str(len(ciphertext)).encode()
            ciphertext[token] = data
            return token
        if args == ("-d", "-i", "/identity") and data in ciphertext:
            return ciphertext[data]
        raise Invalid("recipient refused")

    monkeypatch.setattr("domain_config.age._age", age)


@pytest.mark.parametrize(
    "other",
    [
        replace(BINDING, domain="unrelated"),
        replace(BINDING, subject="2" * 32),
        replace(BINDING, recipient="age1" + "b" * 58),
        replace(BINDING, grants=("health.read",)),
    ],
)
def test_request_requires_exact_owner_policy(other: e.Binding):
    wire = other.request(PARTICIPANT, 100)
    with pytest.raises(Invalid):
        BINDING.authenticate(wire, PARTY, 100)


def test_requests_require_live_registered_signer():
    first = BINDING.request(PARTICIPANT, 100)
    second = BINDING.request(PARTICIPANT, 100)
    assert BINDING.authenticate(first, PARTY, 100) != BINDING.authenticate(second, PARTY, 100)
    for verifier, when in [(DOMAIN, 100), (PARTY, 99), (PARTY, 100 + e.WINDOW)]:
        with pytest.raises(Invalid):
            BINDING.authenticate(first, verifier, when)


def test_apply_binds_ciphertext_serial_and_request():
    request = BINDING.request(PARTICIPANT, 100)
    access = e.Access(4, b"one-time-fixture")
    grant = e.approve(BINDING, request, PARTY, OWNER, TOOL, access, 101)
    assert b"one-time-fixture" not in grant
    assert "one-time-fixture" not in repr(access)

    def apply(
        wire: bytes = request,
        owner: s.Verifier = DOMAIN,
        serial: int = 3,
        key: Path = Path("/identity"),
        now: int = 104,
    ) -> e.Access:
        return e.apply(BINDING, wire, PARTY, owner, TOOL, key, grant, after=serial, now=now)

    assert apply() == access
    for refused in (
        lambda: apply(wire=BINDING.request(PARTICIPANT, 100)),
        lambda: apply(owner=PARTY),
        lambda: apply(serial=4),
        lambda: apply(serial=5),
        lambda: apply(key=Path("/other")),
        lambda: apply(now=100 + e.WINDOW),
    ):
        with pytest.raises(Invalid):
            refused()
    with pytest.raises(Invalid):
        DOMAIN.verify("record", grant)


@pytest.mark.parametrize(
    "wire",
    [
        b"{}",
        b'{"k":1,"k":2}',
        b'{"k":NaN}',
        b'{"k":null} ',
        b"[" * 5000,
        b"!" * (s.MAX_STATEMENT + 1),
        b'{"signature":4,"statement":3}',
    ],
)
def test_bad_envelopes_refuse(wire: bytes):
    with pytest.raises(Invalid):
        DOMAIN.verify("grant", wire)


@pytest.mark.parametrize(
    "stream", [STREAM, replace(STREAM, category="request"), replace(STREAM, category="event")]
)
def test_authenticated_publication(stream: Stream):
    objects = Memory()
    key = publish(objects, stream, ITEM, PARTICIPANT, now=101, lifetime=100)
    assert key == stream.path(7)
    assert retrieve(objects, stream, 7, PARTY, after=6, now=199, lifetime=100) == ITEM
    with pytest.raises(FileExistsError):
        publish(objects, stream, ITEM, PARTICIPANT, now=101, lifetime=100)
    for verifier, after, now, lifetime in [
        (DOMAIN, 0, 100, 100),
        (PARTY, 7, 105, 100),
        (PARTY, 0, 200, 100),
        (PARTY, 0, 99, 100),
        (PARTY, 0, 101, 99),
    ]:
        with pytest.raises(Invalid):
            retrieve(objects, stream, 7, verifier, after=after, now=now, lifetime=lifetime)
    other = replace(stream, subject="2" * 32)
    objects.objects[other.path(7)] = objects.objects[key]
    with pytest.raises(Invalid):
        retrieve(objects, other, 7, PARTY, after=6, now=101, lifetime=100)
    objects.online = False
    with pytest.raises(OSError):
        retrieve(objects, stream, 7, PARTY, after=6, now=101, lifetime=100)


@pytest.mark.parametrize(
    "bad",
    [
        replace(ITEM, expires=99),
        replace(ITEM, sequence=True),
        replace(ITEM, payload=b""),
        replace(ITEM, payload=b"x" * (MAX_PAYLOAD + 1)),
    ],
    ids=["interval", "boolean", "empty", "oversize"],
)
def test_bad_record_not_published(bad: Record):
    objects = Memory()
    with pytest.raises(Invalid):
        publish(objects, STREAM, bad, PARTICIPANT, now=100, lifetime=100)
    assert not objects.objects


def test_publisher_checks_stored_bytes(monkeypatch: pytest.MonkeyPatch):
    storage = Memory()

    def wrong(key: str, limit: int) -> bytes:
        return b"changed"

    monkeypatch.setattr(storage, "read", wrong)
    with pytest.raises(Invalid):
        publish(storage, STREAM, ITEM, PARTICIPANT, now=100, lifetime=100)
    with pytest.raises(Invalid):
        replace(STREAM, name="../other").path(7)


def test_poll_without_listing_and_refresh_after_expiration():
    data = Memory()
    update(data, STREAM, ITEM, PARTICIPANT, PARTY, previous=0, now=100, lifetime=100)
    assert poll(data, STREAM, PARTY, after=0, now=101, lifetime=100) == ITEM
    with pytest.raises(Invalid):
        poll(data, STREAM, PARTY, after=7, now=102, lifetime=100)
    with pytest.raises(Invalid):
        poll(data, STREAM, PARTY, after=0, now=200, lifetime=100)
    new = Record(8, 205, 240, b"recovered")
    for previous in (5, 8):
        with pytest.raises(Invalid):
            update(data, STREAM, new, PARTICIPANT, PARTY, previous=previous, now=210, lifetime=100)
    update(data, STREAM, new, PARTICIPANT, PARTY, previous=7, now=210, lifetime=100)
    assert poll(data, STREAM, PARTY, after=7, now=215, lifetime=100) == new
    with pytest.raises(Invalid):
        poll(data, STREAM, DOMAIN, after=7, now=215, lifetime=100)
    with pytest.raises(Invalid):
        replace(STREAM, category="event").current()
    assert set(data.objects) == {STREAM.current()}


def test_concurrent_update_refuses(monkeypatch: pytest.MonkeyPatch):
    data = Memory()
    update(data, STREAM, ITEM, PARTICIPANT, PARTY, previous=0, now=100, lifetime=100)

    def conflict(key: str, expected: bytes, wire: bytes) -> None:
        raise FileExistsError

    monkeypatch.setattr(data, "replace", conflict)
    with pytest.raises(FileExistsError):
        update(
            data,
            STREAM,
            replace(ITEM, sequence=8),
            PARTICIPANT,
            PARTY,
            previous=7,
            now=103,
            lifetime=100,
        )
    assert poll(data, STREAM, PARTY, after=0, now=103, lifetime=100) == ITEM


def test_signed_health_distinguishes_service_storage_delay_and_expiration():
    from uuid import UUID

    import domain_health as health
    from domain_health.signed import Channel

    policy = health.Policy(UUID(BINDING.subject), "a" * 40, 100, 20, 5)
    channel = Channel("example", policy.entity, PARTY, 120)
    storage = Memory()

    class Reader:
        def read(self, key: str, limit: int) -> bytes:
            return storage.read(key, limit)

    observer = Reader()
    assert channel.send(storage, health.Record(policy), PARTICIPANT, previous=0, now=100) == 1
    assert channel.receive(observer, after=0, now=101).status is health.Status.UNKNOWN
    sample = health.Assessment(102, health.Status.UNHEALTHY, "check-failed")
    failure = health.Record(policy, sample)
    assert channel.send(storage, failure, PARTICIPANT, previous=1, now=103) == 2
    assert channel.receive(observer, after=1, now=127).status is health.Status.UNHEALTHY
    assert channel.receive(observer, after=1, now=128).status is health.Status.STALE
    with pytest.raises(Invalid):
        channel.receive(observer, after=2, now=128)
    with pytest.raises(Invalid):
        channel.receive(observer, after=1, now=223)
    with pytest.raises(Invalid):
        replace(channel, publisher=DOMAIN).receive(observer, after=1, now=103)
    with pytest.raises(health.InvalidRecord):
        replace(channel, entity=UUID(int=25)).send(
            storage, failure, PARTICIPANT, previous=0, now=103
        )
    with pytest.raises(health.InvalidRecord):
        replace(channel, retention=25).send(storage, failure, PARTICIPANT, previous=2, now=103)
    storage.online = False
    with pytest.raises(OSError):
        channel.receive(observer, after=1, now=103)
