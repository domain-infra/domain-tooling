"""Private, owner-scoped restic catalog. No filenames, credentials or command output."""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime

from domain_config import NAME, Invalid, table, text
from domain_config.enrollment import ID
from domain_config.statements import check

from .model import HASH, items

MAX_CATALOG = 4 * 1024 * 1024
MAX_SNAPSHOTS = 8192
REVISION = re.compile("[0-9a-f]{40}([0-9a-f]{24})?")
STAMP = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z", re.ASCII)


def timestamp(value: str) -> str:
    match = STAMP.fullmatch(text(value))
    if not match:
        raise Invalid("Snapshot time refused")
    try:
        datetime.fromisoformat(match[1])
    except ValueError:
        raise Invalid("Snapshot time refused") from None
    return match[1] + "." + (match[2] or "").ljust(9, "0") + "Z"


def document(data: bytes, limit: int = MAX_CATALOG) -> object:
    check(0 < len(data) <= limit)
    try:
        return json.loads(data)
    except (ValueError, RecursionError):
        raise Invalid("Snapshot metadata refused") from None


@dataclass(frozen=True, repr=False)
class Snapshot:
    identifier: str
    created: str
    revision: str
    tree: str

    def fields(self) -> dict[str, str]:
        check(
            HASH.fullmatch(text(self.identifier)) is not None
            and HASH.fullmatch(text(self.tree)) is not None
        )
        check(
            REVISION.fullmatch(text(self.revision)) is not None
            and timestamp(self.created) == self.created
        )
        return {
            "id": self.identifier,
            "time": self.created,
            "revision": self.revision,
            "tree": self.tree,
        }


@dataclass(frozen=True, repr=False)
class Catalog:
    domain: str
    subject: str
    snapshots: tuple[Snapshot, ...] = field(repr=False)

    def __post_init__(self) -> None:
        check(
            NAME.fullmatch(text(self.domain)) is not None
            and ID.fullmatch(text(self.subject)) is not None
        )
        check(len(self.snapshots) <= MAX_SNAPSHOTS)
        for item in self.snapshots:
            item.fields()
        check(len({item.identifier for item in self.snapshots}) == len(self.snapshots))
        check(
            self.snapshots
            == tuple(sorted(self.snapshots, key=lambda s: (s.created, s.identifier)))
        )

    def encode(self) -> bytes:
        wire = json.dumps(
            {
                "version": 1,
                "domain": self.domain,
                "subject": self.subject,
                "snapshots": [s.fields() for s in self.snapshots],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
        check(len(wire) <= MAX_CATALOG)
        return wire

    @classmethod
    def parse(cls, data: bytes) -> "Catalog":
        obj = table(document(data))
        entries = tuple(
            Snapshot(
                text(r.get("id")),
                text(r.get("time")),
                text(r.get("revision")),
                text(r.get("tree")),
            )
            for r in map(table, items(obj.get("snapshots")))
        )
        catalog = cls(text(obj.get("domain")), text(obj.get("subject")), entries)
        check(data == catalog.encode())
        return catalog

    def select(self, identifier: str | None = None) -> Snapshot:
        check(bool(self.snapshots))
        if identifier is None:
            check(
                len(self.snapshots) == 1
                or self.snapshots[-1].created != self.snapshots[-2].created
            )
            return self.snapshots[-1]
        for item in self.snapshots:
            if item.identifier == identifier:
                return item
        raise Invalid("Snapshot selection unavailable")


def catalog(domain: str, subject: str, raw: bytes) -> Catalog:
    """The dedicated repository cannot contain another owner's data."""
    found: list[Snapshot] = []
    rows = items(document(raw, 16 * 1024 * 1024))
    check(len(rows) <= MAX_SNAPSHOTS)
    for row in map(table, rows):
        check(row.get("hostname") == subject)
        tags = items(row.get("tags"))
        check(len(tags) == 2 and tags.count("domain-" + domain) == 1)
        revision = next(text(t) for t in tags if t != "domain-" + domain)
        check(revision.startswith("revision-"))
        found.append(
            Snapshot(
                text(row.get("id")),
                timestamp(text(row.get("time"))),
                revision.removeprefix("revision-"),
                text(row.get("tree")),
            )
        )
    return Catalog(domain, subject, tuple(sorted(found, key=lambda s: (s.created, s.identifier))))
