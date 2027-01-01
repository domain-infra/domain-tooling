"""Read the System's public enrollment assignments and authenticate current publishers."""

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from domain_delegation import VERSION, Route, decode, encode
from domain_delegation.schema import Message, check, key, mapping, name, natural, sequence
from domain_delegation.transport import ROOT, Publisher, exchange

# Bound the root-owned local record separately from IPC frames and CLI pages.
LIMIT = 1024 * 1024


def assignments(entries: tuple[Publisher, ...]) -> bytes:
    """Only service addresses are public. Descriptions and policy come from live peers."""
    targets = [entry.route.envelope() | {"uid": entry.uid} for entry in entries]
    raw = encode({"version": VERSION, "targets": targets}, LIMIT)
    parse(raw)
    return raw


def parse(data: bytes) -> dict[str, Publisher]:
    record = decode(data, LIMIT)
    check(record.keys() == {"version", "targets"} and natural(record["version"]) == VERSION)
    authorities: dict[UUID, tuple[int, UUID]] = {}
    accounts: dict[int, UUID] = {}
    resources: dict[str, UUID] = {}
    result: dict[str, Publisher] = {}
    for row in sequence(record["targets"]):
        item = mapping(row)
        uid = natural(item["uid"])
        route = Route(
            key(item["owner"]),
            key(item["generation"]),
            name(item["resource"]),
            name(item["target"]),
        )
        check(natural(item["version"]) == VERSION and item == route.envelope() | {"uid": uid})
        binding = uid, route.generation
        check(route.target not in result)
        check(authorities.setdefault(route.owner, binding) == binding)
        check(accounts.setdefault(uid, route.owner) == route.owner)
        check(resources.setdefault(route.resource, route.owner) == route.owner)
        result[route.target] = Publisher(route, uid)
    return result


@dataclass(frozen=True, slots=True)
class Enrollment:
    """Paths and administrator UID come exclusively from the installed System."""

    root: Path = ROOT
    administrator: int = 0

    @property
    def record(self) -> Path:
        return self.root.parent / "publishers.json"

    def read_record(self) -> bytes:
        path = self.record
        for directory in (self.root.parent, self.root):
            meta = directory.lstat()
            check(
                stat.S_ISDIR(meta.st_mode)
                and meta.st_uid == self.administrator
                and not meta.st_mode & 0o022
            )
            check(directory.resolve(strict=True) == directory)
        info = path.lstat()
        check(
            stat.S_ISREG(info.st_mode) and info.st_uid == self.administrator and info.st_nlink == 1
        )
        check(not info.st_mode & 0o022 and 0 < info.st_size <= LIMIT)
        with path.open("rb") as stream:
            raw = stream.read(LIMIT + 1)
            current = os.fstat(stream.fileno())
        check(
            os.path.samestat(info, current)
            and info.st_mtime_ns == current.st_mtime_ns
            and len(raw) == info.st_size
        )
        return raw

    def current(self) -> dict[str, Publisher]:
        return parse(self.read_record())

    def lookup(self, target: str) -> Publisher:
        return self.current()[name(target)]

    def contact(self, entry: Publisher, packet: Message) -> Message:
        def verified() -> Publisher:
            current = self.lookup(entry.route.target)
            check(entry == current)
            return current

        return exchange(verified, packet, root=self.root, administrator=self.administrator)
