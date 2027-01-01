"""Reconstruct the exact owner-selected inventory without any service or listing."""

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from graphlib import CycleError, TopologicalSorter
from pathlib import Path

from domain_config import Invalid
from domain_config.statements import canonical, check
from domain_records import Reader

from .model import Deployment, Retired
from .publication import Channel, Entry


@dataclass(frozen=True)
class Inventory:
    domain: str
    participants: tuple[tuple[str, Entry], ...] = field(repr=False)

    def order(self) -> tuple[tuple[str, Deployment], ...]:
        active = {
            subject: entry.state
            for subject, entry in self.participants
            if isinstance(entry.state, Deployment)
        }
        graph = TopologicalSorter[str]()
        for subject in sorted(active):
            needs = active[subject].dependencies
            check(all(dep in active for dep in needs))
            graph.add(subject, *needs)
        try:
            return tuple((s, active[s]) for s in graph.static_order())
        except CycleError:
            raise Invalid("Recovery dependency cycle") from None

    def checkpoint(self) -> str:
        pins = [[subject, e.pin.sequence, e.pin.digest] for subject, e in self.participants]
        return hashlib.sha256(
            canonical({"version": 1, "domain": self.domain, "participants": pins})
        ).hexdigest()


def inspect_inventory(
    domain: str,
    owners: Mapping[str, Channel],
    storage: Reader,
    age: Path,
    identity: Path,
    *,
    now: int,
    prior: Inventory | None = None,
) -> Inventory:
    """Read an independently selected roster. Return only a complete, coherent plan."""
    check(0 < len(owners) <= 1024)
    earlier: dict[str, Entry] = {}
    if prior is not None:
        check(prior.domain == domain)
        earlier = dict(prior.participants)
        check(len(set(earlier) | set(owners)) <= 1024)
    entries: list[tuple[str, Entry]] = []
    for subject in sorted(set(earlier) | set(owners)):
        if subject not in owners:
            check(isinstance(earlier[subject].state, Retired))
            entries.append((subject, earlier[subject]))
            continue
        channel = owners[subject]
        check((channel.domain, channel.subject) == (domain, subject))
        entry = channel.retrieve(storage, age, identity, now=now, prior=earlier.get(subject))
        entries.append((subject, entry))
    result = Inventory(domain, tuple(entries))
    result.order()
    return result


def reconstruct(
    domain: str,
    owners: Mapping[str, Channel],
    storage: Reader,
    age: Path,
    identity: Path,
    *,
    now: int,
    expected: str,
    prior: Inventory | None = None,
) -> Inventory:
    """Accept only an independently approved whole-inventory selection."""
    result = inspect_inventory(domain, owners, storage, age, identity, now=now, prior=prior)
    check(result.checkpoint() == expected)
    return result
