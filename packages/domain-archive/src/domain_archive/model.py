"""Portable owner metadata and local resource budgets. No domain service dependency."""

import re
from dataclasses import dataclass
from uuid import UUID


class Refused(ValueError):
    """Public failures expose neither member names nor underlying tool diagnostics."""


def require(condition: bool) -> None:
    if not condition:
        raise Refused("Archive refused")


@dataclass(frozen=True, repr=False)
class Description:
    """Owners choose stable entity identifiers and UTC epoch seconds."""

    archive: UUID
    kind: str
    identity: str
    created: int
    retain_until: int | None = None

    def __post_init__(self) -> None:
        require(type(self.archive) is UUID and self.archive.int != 0)
        require(
            type(self.kind) is str and re.fullmatch("[a-z][a-z0-9-]{0,62}", self.kind) is not None
        )
        require(
            type(self.identity) is str
            and self.identity.isprintable()
            and 1 <= len(self.identity) <= 256
            and self.identity == self.identity.strip()
        )
        require(type(self.created) is int and 0 < self.created < 2**63)
        if self.retain_until is not None:
            require(type(self.retain_until) is int and self.created < self.retain_until < 2**63)


@dataclass(frozen=True)
class Limits:
    entries: int = 250_000
    payload: int = 4 * 1024**4
    catalog: int = 64 * 1024**2

    def __post_init__(self) -> None:
        for n in (self.entries, self.payload, self.catalog):
            require(type(n) is int and 0 < n < 2**63)


@dataclass(frozen=True, repr=False)
class Receipt:
    """Pin the exact encrypted bytes through independently trusted custody."""

    size: int
    sha256: str

    def __post_init__(self) -> None:
        require(type(self.size) is int and 0 < self.size < 2**63)
        require(type(self.sha256) is str and re.fullmatch("[a-f0-9]{64}", self.sha256) is not None)
