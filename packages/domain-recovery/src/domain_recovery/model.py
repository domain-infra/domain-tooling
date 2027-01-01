"""Typed recovery inputs. Only the owner interprets storage aliases and access material."""

import hashlib
import re
from dataclasses import dataclass, field
from typing import BinaryIO, Literal, cast

from domain_config import NAME, table, text
from domain_config.enrollment import ID
from domain_config.statements import check, decode, encode, positive

HASH = re.compile("[0-9a-f]{64}")
type Role = Literal["app", "host", "component"]


def items(value: object) -> list[object]:
    check(type(value) is list)
    return cast(list[object], value)


@dataclass(frozen=True, repr=False)
class Artifact:
    """A pinned object in a store selected by independent policy."""

    store: str
    key: str
    size: int
    sha256: str

    def fields(self) -> dict[str, object]:
        check(NAME.fullmatch(text(self.store)) is not None)
        check(
            0 < len(text(self.key)) <= 1024
            and all(
                re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,254}", item)
                for item in self.key.split("/")
            )
        )
        check(positive(self.size) and HASH.fullmatch(text(self.sha256)) is not None)
        return {"store": self.store, "key": self.key, "size": self.size, "sha256": self.sha256}

    @classmethod
    def parse(cls, raw: object) -> "Artifact":
        data = table(raw)
        result = cls(
            text(data.get("store")),
            text(data.get("key")),
            cast(int, data.get("size")),
            text(data.get("sha256")),
        )
        check(result.fields() == data)
        return result

    def verify(self, stream: BinaryIO, *, limit: int) -> None:
        """Verify bounded, already isolated bytes before an owner uses them."""
        self.fields()
        check(positive(limit) and self.size <= limit)
        check(digest_stream(stream, self.size) == self.sha256)


def digest_stream(stream: BinaryIO, size: int, copy: BinaryIO | None = None) -> str:
    """Read exactly the declared size, optionally staging the same bytes privately."""
    check(positive(size))
    remaining = size
    digest = hashlib.sha256()
    while remaining:
        chunk = stream.read(min(remaining, 1024 * 1024))
        check(type(chunk) is bytes and 0 < len(chunk) <= remaining)
        digest.update(chunk)
        if copy is not None:
            check(copy.write(chunk) == len(chunk))
        remaining -= len(chunk)
    check(stream.read(1) == b"")
    return digest.hexdigest()


@dataclass(frozen=True, repr=False)
class Deployment:
    """The deployed commit and preserved inputs for an active participant."""

    role: Role
    revision: str
    repository: Artifact
    dependencies: tuple[str, ...] = ()
    artifacts: tuple[Artifact, ...] = ()
    snapshots: Artifact | None = None
    access: bytes | None = field(default=None, repr=False)

    def fields(self) -> dict[str, object]:
        check(self.role in ("app", "host", "component"))
        check(re.fullmatch("[a-f0-9]{40}([a-f0-9]{24})?", text(self.revision)) is not None)
        check(
            len(self.dependencies) <= 128 and all(ID.fullmatch(text(s)) for s in self.dependencies)
        )
        check(tuple(sorted(set(self.dependencies))) == self.dependencies)
        check(len(self.artifacts) <= 128)
        refs = (self.repository, *self.artifacts) + ((self.snapshots,) if self.snapshots else ())
        check(len({(item.store, item.key) for item in refs}) == len(refs))
        check(
            self.access is None or (type(self.access) is bytes and 0 < len(self.access) <= 16384)
        )
        return {
            "lifecycle": "active",
            "role": self.role,
            "revision": self.revision,
            "repository": self.repository.fields(),
            "dependencies": list(self.dependencies),
            "artifacts": [item.fields() for item in self.artifacts],
            "snapshots": self.snapshots.fields() if self.snapshots else None,
            "access": None if self.access is None else encode(self.access),
        }


@dataclass(frozen=True)
class Retired:
    """An explicit terminal record contains no operational references or credentials."""

    def fields(self) -> dict[str, object]:
        return {"lifecycle": "retired"}


type State = Deployment | Retired


def parse(raw: object) -> State:
    data = table(raw)
    if data == Retired().fields():
        return Retired()
    snapshots = data.get("snapshots")
    access = data.get("access")
    result = Deployment(
        cast(Role, text(data.get("role"))),
        text(data.get("revision")),
        Artifact.parse(data.get("repository")),
        tuple(text(s) for s in items(data.get("dependencies"))),
        tuple(Artifact.parse(ref) for ref in items(data.get("artifacts"))),
        None if snapshots is None else Artifact.parse(snapshots),
        None if access is None else decode(text(access)),
    )
    check(result.fields() == data)
    return result
