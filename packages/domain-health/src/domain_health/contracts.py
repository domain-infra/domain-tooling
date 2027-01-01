"""Import these assertions into pytest. Only the disposable store check writes."""

from uuid import UUID

from domain_health import (
    Assessment,
    Conflict,
    Policy,
    Publisher,
    Reader,
    Record,
    Status,
    deploy,
    effective,
    publish,
    retrieve,
)


def check_publication(reader: Reader, policy: Policy, *, now: int, expected: Status) -> None:
    """Observe a deployed owner through the same independent path as its monitor."""
    record = retrieve(reader, policy.entity)
    assert record is not None, "Health policy missing"
    assert record.policy == policy, "Deployment mismatch"
    assert effective(record, now=now) == expected, "Unexpected health state"


def check_store(store: Publisher, reader: Reader, entity: UUID) -> None:
    """Run against an empty, disposable object with separate read access."""
    policy = Policy(entity, "a" * 40, 100, 30, 5)
    assert store.read() is None and reader.read() is None, "Requires empty health fixture"
    if not __debug__:
        raise RuntimeError("Assertions required")
    deployed = deploy(store, policy, now=100)
    assert deployed == Record(policy)
    before = reader.read()
    assert before is not None
    check_publication(reader, policy, now=135, expected=Status.UNKNOWN)
    check_publication(reader, policy, now=136, expected=Status.STALE)
    for n, status in enumerate(
        (Status.HEALTHY, Status.DEGRADED, Status.UNHEALTHY, Status.HEALTHY), start=1
    ):
        when = 100 + n * 40
        sample = Assessment(when, status, "fixture")
        result = publish(store, policy, sample, now=when)
        assert result == Record(policy, sample)
        assert retrieve(reader, entity) == result
        check_publication(reader, policy, now=when + 35, expected=status)
        check_publication(reader, policy, now=when + 36, expected=Status.STALE)
    current = reader.read()
    try:
        store.replace(before, before)
    except Conflict:
        pass
    else:
        raise AssertionError("Stale writer accepted")
    assert current is not None and reader.read() == current
