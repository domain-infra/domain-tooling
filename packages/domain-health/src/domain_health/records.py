"""Owners publish observations. Each reader computes health at its own clock."""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import cast
from uuid import UUID

VERSION = 1
MAX_BYTES = 2048
MAX_TIME = 253402300799


class InvalidRecord(ValueError):
    """An invalid or incompatible policy or assessment. Never include its data."""


def require(condition: bool) -> None:
    if not condition:
        raise InvalidRecord("Invalid health record")


def seconds(value: int, minimum: int = 1) -> None:
    require(type(value) is int and minimum <= value <= MAX_TIME)


class Status(StrEnum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    STALE = "stale"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Policy:
    """One deployment. The deployment time also distinguishes a rollback."""

    entity: UUID
    revision: str
    deployed_at: int
    cadence: int
    delay: int

    def __post_init__(self) -> None:
        require(type(self.entity) is UUID and self.entity.int != 0)
        require(
            type(self.revision) is str
            and re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", self.revision) is not None
        )
        seconds(self.deployed_at)
        seconds(self.cadence)
        seconds(self.delay, 0)
        require(self.cadence + self.delay <= MAX_TIME - self.deployed_at)


@dataclass(frozen=True, slots=True)
class Assessment:
    assessed_at: int
    status: Status
    summary: str

    def __post_init__(self) -> None:
        seconds(self.assessed_at)
        require(
            type(self.status) is Status
            and self.status in (Status.HEALTHY, Status.DEGRADED, Status.UNHEALTHY)
        )
        # Publishers choose fixed, short diagnostic categories. No free-form output.
        require(
            type(self.summary) is str
            and len(self.summary) <= 64
            and re.fullmatch(r"[a-z]{1,20}(?:-[a-z]{1,20}){0,6}", self.summary) is not None
        )


@dataclass(frozen=True, slots=True)
class Record:
    policy: Policy
    latest: Assessment | None = None

    def __post_init__(self) -> None:
        require(type(self.policy) is Policy)
        if self.latest is not None:
            require(
                type(self.latest) is Assessment
                and self.latest.assessed_at >= self.policy.deployed_at
            )


def assess(probe: Callable[[], tuple[Status, str]], *, now: int) -> Assessment:
    """Convert an unsuccessful live check to a publishable failure."""
    seconds(now)
    try:
        status, summary = probe()
        return Assessment(now, status, summary)
    except Exception:
        return Assessment(now, Status.UNHEALTHY, "assessment-failed")


def effective(record: Record | None, *, now: int) -> Status:
    seconds(now)
    if record is None:
        return Status.UNKNOWN
    policy = record.policy
    latest = record.latest
    start = policy.deployed_at if latest is None else latest.assessed_at
    if now < start:
        return Status.UNKNOWN
    if now > start + policy.cadence + policy.delay:
        return Status.STALE
    return Status.UNKNOWN if latest is None else latest.status


def encode(record: Record) -> bytes:
    policy = record.policy
    latest = record.latest
    data = {
        "version": VERSION,
        "entity": str(policy.entity),
        "revision": policy.revision,
        "deployed_at": policy.deployed_at,
        "cadence": policy.cadence,
        "delay": policy.delay,
        "latest": None
        if latest is None
        else {
            "assessed_at": latest.assessed_at,
            "status": latest.status.value,
            "summary": latest.summary,
        },
    }
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")


def decode(data: bytes, expected: UUID) -> Record:
    """Accept only a canonical record for the independently selected entity."""
    require(type(data) is bytes and 0 < len(data) <= MAX_BYTES)
    try:
        fields: dict[str, object] = json.loads(data.decode("ascii"))
        require(fields["entity"] == str(expected))
        policy = Policy(
            expected,
            cast(str, fields["revision"]),
            cast(int, fields["deployed_at"]),
            cast(int, fields["cadence"]),
            cast(int, fields["delay"]),
        )
        item = cast(dict[str, object] | None, fields["latest"])
        latest = (
            None
            if item is None
            else Assessment(
                cast(int, item["assessed_at"]), Status(item["status"]), cast(str, item["summary"])
            )
        )
        record = Record(policy, latest)
        require(encode(record) == data)
        return record
    except (TypeError, ValueError, KeyError, RecursionError, OverflowError):
        raise InvalidRecord("Invalid health record") from None
