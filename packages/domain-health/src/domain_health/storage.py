"""One pre-authorized entity per handle. Consumers only need read access."""

from typing import Protocol
from uuid import UUID

from domain_health.records import Assessment, Policy, Record, decode, encode, require, seconds


class Unavailable(Exception):
    """Storage could not be reached. There is no new observation about the entity."""


class Conflict(Exception):
    """Re-read before deciding whether another write is still appropriate."""


class Reader(Protocol):
    def read(self) -> bytes | None:
        """Return the current object, or None only for confirmed absence."""
        ...


class Publisher(Reader, Protocol):
    def replace(self, expected: bytes | None, data: bytes) -> None:
        """Atomically match the previous object or raise Conflict."""
        ...


def retrieve(reader: Reader, expected: UUID) -> Record | None:
    data = reader.read()
    return None if data is None else decode(data, expected)


def deploy(store: Publisher, policy: Policy, *, now: int) -> Record:
    """Install a new policy. A repeat must preserve any reports already received."""
    seconds(now)
    require(policy.deployed_at <= now)
    previous = store.read()
    if previous is not None:
        current = decode(previous, policy.entity)
        if current.policy == policy:
            return current
        last = current.latest.assessed_at if current.latest else current.policy.deployed_at
        if policy.deployed_at <= last:
            raise Conflict
    result = Record(policy)
    store.replace(previous, encode(result))
    return result


def publish(store: Publisher, policy: Policy, assessment: Assessment, *, now: int) -> Record:
    """Bind a result to the exact policy loaded by the job before assessment."""
    seconds(now)
    require(assessment.assessed_at <= now)
    result = Record(policy, assessment)
    previous = store.read()
    if previous is None:
        raise Conflict
    current = decode(previous, policy.entity)
    if current.policy != policy:
        raise Conflict
    if current == result:
        return current
    if current.latest and current.latest.assessed_at >= assessment.assessed_at:
        raise Conflict
    store.replace(previous, encode(result))
    return result
