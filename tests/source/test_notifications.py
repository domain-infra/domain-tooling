"""Exercise authorized recipients, lost acknowledgements and bounded failover."""

from dataclasses import replace
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from domain_health.monitor import TRANSITIONS, Subscription
from domain_notifications import delivery
from domain_notifications.delivery import Directory, Grant, Notice, Notifications, State
from domain_notifications.event import Event, Kind, Severity

ISSUER, ENTITY, TEAM, HUMAN, AGENT, OTHER = [UUID(int=n) for n in range(1, 7)]
MESSAGE = Event(UUID(int=101), ISSUER, ENTITY, TEAM, Kind.STALE, Severity.CRITICAL, 100, 300)
RULE = Grant(ISSUER, ENTITY, TEAM, frozenset(Kind(name) for name in TRANSITIONS))
PHONE, LAPTOP, THREAD, PEER = [UUID(int=n) for n in range(7, 11)]
ROUTES = {HUMAN: (PHONE, LAPTOP), AGENT: (THREAD,), OTHER: (PEER,)}
DIRECTORY = Directory(frozenset({RULE}), ROUTES, {TEAM: frozenset({HUMAN, AGENT})})


@pytest.fixture
def service(tmp_path: Path) -> Notifications:
    path = tmp_path / "delivery.db"
    delivery.initialize(path)
    return Notifications(path, DIRECTORY)


def test_source_controls_immutable_audience_subject_and_meaning(service: Notifications):
    with pytest.raises(ValueError):
        service.submit(OTHER, MESSAGE, 100)
    for event in (
        replace(MESSAGE, subject=OTHER),
        replace(MESSAGE, audience=OTHER),
        replace(MESSAGE, kind=Kind.DECISION_REQUESTED),
        replace(MESSAGE, issuer=OTHER),
    ):
        with pytest.raises(ValueError):
            service.submit(event.issuer, event, 100)
    with pytest.raises(ValueError):
        service.submit(ISSUER, MESSAGE, 300)
    for _ in range(2):
        assert service.submit(ISSUER, MESSAGE, 100) == MESSAGE.identifier
    with pytest.raises(ValueError):
        service.submit(ISSUER, replace(MESSAGE, severity=Severity.INFO), 101)
    assert [r.event for r in service.inbox(HUMAN, 100)] == [MESSAGE]
    assert [r.event for r in service.inbox(AGENT, 100)] == [MESSAGE]
    assert not service.inbox(OTHER, 100, MESSAGE.identifier)
    with pytest.raises(ValueError):
        service.inbox(ISSUER, 100)
    assert service.inbox(AGENT, 300)[0].state == State.EXPIRED
    assert service.claim(301) is None


def test_failure_retry_escalation_and_no_recursive_delivery(service: Notifications):
    service.submit(ISSUER, MESSAGE, 100)
    sent: list[Notice] = []

    def send(task: Notice) -> UUID:
        sent.append(task)
        if task.recipient == AGENT:
            raise OSError("synthetic failure")
        return task.identifier if task.route == LAPTOP else uuid4()

    now = 100

    def tick() -> int:
        return now

    assert service.deliver(send, tick) == State.PENDING
    assert service.deliver(send, tick) == State.PENDING
    assert service.deliver(send, tick) is None
    now = 102
    for _ in range(2):
        service.deliver(send, tick)
    assert service.inbox(AGENT, now)[0].state == State.FAILED
    now = 106
    assert service.deliver(send, tick) == State.DELIVERED
    assert service.deliver(send, tick) is None
    assert [task.route for task in sent if task.recipient == HUMAN] == [
        PHONE,
        PHONE,
        LAPTOP,
    ]
    assert {task.route for task in sent if task.recipient == AGENT} == {THREAD}
    assert len({task.identifier for task in sent}) == 2
    assert service.inbox(HUMAN, now)[0].attempts == 3
    assert len(service.inbox(AGENT, now)) == 1
    assert service.inbox(AGENT, now)[0].attempts == 2


def test_interrupted_delivery_is_reclaimed_with_stable_id(service: Notifications):
    service.submit(ISSUER, MESSAGE, 100)
    first = service.claim(100)
    second = service.claim(100)
    assert first and second and second.recipient != first.recipient
    assert service.complete(second, second.identifier, 100) == State.DELIVERED
    restarted = Notifications(service.path, service.directory)
    assert restarted.claim(129) is None
    retry = restarted.claim(130)
    assert retry and retry.identifier == first.identifier and retry.claim != first.claim
    with pytest.raises(ValueError):
        restarted.complete(first, first.identifier, 130)
    assert restarted.complete(retry, retry.identifier, 131) == State.DELIVERED


def test_membership_changes_cannot_transfer_pending_delivery(service: Notifications):
    service.submit(ISSUER, MESSAGE, 100)
    current = replace(service, directory=replace(DIRECTORY, groups={TEAM: frozenset({OTHER})}))
    assert current.submit(ISSUER, MESSAGE, 100) == MESSAGE.identifier
    assert not current.inbox(HUMAN, 100) and not current.inbox(OTHER, 100)
    assert current.claim(100) is None
    assert service.inbox(HUMAN, 100)[0].state == State.REVOKED
    assert service.inbox(AGENT, 100)[0].state == State.REVOKED


def test_role_state_missing_swapped_or_public_is_refused(service: Notifications):
    with pytest.raises(FileExistsError):
        delivery.initialize(service.path)
    with pytest.raises(ValueError):
        Subscription(service.path).next()
    service.path.chmod(0o644)
    with pytest.raises(ValueError):
        service.claim(100)
    service.path.unlink()
    with pytest.raises(FileNotFoundError):
        service.claim(100)
    assert not service.path.exists()


@pytest.mark.parametrize(
    "routes",
    [
        {HUMAN: ()},
        {HUMAN: (PHONE, PHONE)},
        {HUMAN: (PHONE,), OTHER: (PHONE,)},
        {AGENT: (UUID(int=0),)},
    ],
)
def test_directory_requires_distinct_route_versions(routes: dict[UUID, tuple[UUID, ...]]):
    with pytest.raises(ValueError):
        Directory(frozenset({RULE}), routes, {})


def test_whole_route_replacement_cannot_inherit_a_queued_notice(service: Notifications):
    service.submit(ISSUER, MESSAGE, 100)
    new = {HUMAN: (uuid4(),), AGENT: (uuid4(),)}
    updated = replace(service, directory=replace(DIRECTORY, routes=new))
    assert updated.submit(ISSUER, MESSAGE, 101) == MESSAGE.identifier
    assert updated.claim(101) is None
    for recipient in (HUMAN, AGENT):
        (receipt,) = updated.inbox(recipient, 101)
        assert receipt.state == State.REVOKED and receipt.attempts == 0 and receipt.route is None


def test_skip_withdrawn_route_without_losing_an_original_fallback(service: Notifications):
    original = replace(service, directory=replace(DIRECTORY, groups={TEAM: frozenset({HUMAN})}))
    original.submit(ISSUER, MESSAGE, 100)
    attempt = original.claim(100)
    assert attempt and attempt.route == PHONE
    updated = replace(
        original, directory=replace(original.directory, routes={HUMAN: (uuid4(), LAPTOP)})
    )
    assert updated.claim(129) is None
    second = updated.claim(130)
    assert second and second.attempt == 2 and second.route == LAPTOP
    assert second.identifier == attempt.identifier and second.claim != attempt.claim
    with pytest.raises(ValueError):
        updated.complete(attempt, attempt.identifier, 130)
    assert updated.complete(second, None, 130) == State.PENDING
    retry = updated.claim(134)
    assert retry and retry.route == LAPTOP and retry.attempt == 3
    assert updated.complete(retry, retry.identifier, 134) == State.DELIVERED
    (receipt,) = updated.inbox(HUMAN, 134)
    assert receipt.attempts == 3 and receipt.route == LAPTOP
    assert updated.claim(140) is None


def test_scoped_collector_cannot_retire_or_take_another_delivery(service: Notifications):
    service.submit(ISSUER, MESSAGE, 100)
    second = replace(MESSAGE, identifier=uuid4(), subject=OTHER)
    grant = replace(RULE, subject=OTHER)
    collector = replace(
        service,
        directory=Directory(frozenset({grant}), {HUMAN: (PHONE,)}, {TEAM: frozenset({HUMAN})}),
    )
    collector.submit(ISSUER, second, 101)
    sent: list[delivery.Delivery] = []

    def send(item: delivery.Delivery) -> UUID:
        sent.append(item)
        return item.identifier

    assert collector.attempt(second, HUMAN, send, lambda: 101) == State.DELIVERED
    assert [x.event for x in sent] == [second]
    for user in (AGENT, HUMAN):
        assert service.inbox(user, 102)[0].state == State.PENDING
        assert service.attempt(MESSAGE, user, send, lambda: 102) == State.DELIVERED
    assert [x.recipient for x in sent] == [HUMAN, AGENT, HUMAN]


def test_scoped_attempt_preserves_order_and_excludes_new_members(service: Notifications):
    service.submit(ISSUER, MESSAGE, 100)
    second = replace(MESSAGE, identifier=uuid4())
    service.submit(ISSUER, second, 101)

    def send(item: delivery.Delivery) -> UUID:
        assert item.event == MESSAGE
        return item.identifier

    assert service.attempt(second, HUMAN, send, lambda: 101) == State.PENDING
    newer = replace(
        service, directory=replace(DIRECTORY, groups={TEAM: frozenset({HUMAN, OTHER})})
    )
    newer.submit(ISSUER, MESSAGE, 102)
    assert newer.attempt(MESSAGE, OTHER, send, lambda: 102) is None
    assert newer.attempt(MESSAGE, HUMAN, send, lambda: 102) == State.DELIVERED
    with pytest.raises(ValueError):
        newer.attempt(MESSAGE, AGENT, send, lambda: 102)
