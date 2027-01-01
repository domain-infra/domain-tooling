"""One System-managed publisher process per enrolled authority."""

import fcntl
import os
import socket
import stat
import sys
from collections.abc import Generator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from importlib import import_module
from pathlib import Path
from uuid import UUID

from domain_delegation import VERSION, Grantor, Indeterminate
from domain_delegation.enrollment import Enrollment
from domain_delegation.schema import check, key, mapping, natural
from domain_delegation.transport import Publisher, Resolve, serve


@dataclass(frozen=True, slots=True)
class Service:
    owner: UUID
    generation: UUID
    enrollment: Enrollment = field(default_factory=Enrollment)

    def matches(self, entry: Publisher) -> bool:
        return (
            entry.uid == os.geteuid()
            and entry.route.owner == self.owner
            and entry.route.generation == self.generation
        )

    def lookup(self, target: str) -> Publisher:
        entry = self.enrollment.lookup(target)
        check(self.matches(entry))
        return entry

    @contextmanager
    def listener(self) -> Generator[socket.socket]:
        """Keep exclusive ownership across service starts, including crash cleanup."""
        entries = self.enrollment.current()
        entry = next((entry for entry in entries.values() if self.matches(entry)), None)
        if entry is None:
            raise ValueError("Unassigned publisher")
        directory = self.enrollment.root / str(self.owner)
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(fd)
            check(info.st_uid == entry.uid and not info.st_mode & 0o022)
            check(os.path.samestat(info, directory.lstat()))
            path = directory / "operations.sock"
            self.remove_stale(path)
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                listener.bind(str(path))
                path.chmod(0o666)
                listener.listen(8)
                check(entry == self.lookup(entry.route.target))
                check(path == entry.endpoint(self.enrollment.root, self.enrollment.administrator))
                yield listener
        finally:
            os.close(fd)

    @staticmethod
    def remove_stale(path: Path) -> None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        check(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as probe:
            probe.setblocking(False)
            try:
                probe.connect(str(path))
            except ConnectionRefusedError:
                check(os.path.samestat(info, path.lstat()))
                path.unlink()
                return
        raise ValueError("Publisher already running")

    def accept(self, listener: socket.socket, resolve: Resolve, grantor: Grantor) -> None:
        with listener.accept()[0] as peer, suppress(OSError, ValueError, Indeterminate):
            # An ambiguous result closes this connection. Only a client can request readback.
            serve(peer, self.lookup, resolve, grantor)


def ready(address: str) -> None:
    check(address.startswith(("/", "@")))
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
        channel.connect("\0" + address[1:] if address.startswith("@") else address)
        check(channel.send(b"READY=1") == 7)


def publish(grantor: Grantor) -> None:
    """Entry point for an installed participant. Resolve each peer through the active System."""
    _, owner, generation = sys.argv
    service = Service(key(owner), key(generation))
    # Only the installed System supplies this interface. Standalone clients need no System code.
    interface = import_module("domain_system.interface")
    check(natural(interface.VERSION) == VERSION)

    def resolve(uid: int) -> UUID:
        return key(mapping(interface.identity_for(uid))["identity"])

    with service.listener() as listener:
        ready(os.environ["NOTIFY_SOCKET"])
        while True:
            service.accept(listener, resolve, grantor)
