"""One bounded request on a System-managed Linux sequenced-packet socket."""

import os
import socket
import stat
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from domain_delegation import (
    LIMIT,
    REQUEST_LIMIT,
    VERSION,
    Caller,
    Grantor,
    Indeterminate,
    Route,
    decode,
    dispatch,
    encode,
    validate,
)
from domain_delegation.schema import Message, Refused, check, name

ROOT = Path("/run/domain/authorities")
CREDENTIALS = struct.Struct("3i")
type Credentials = tuple[int, int, int]
type Resolve = Callable[[int], UUID]


@dataclass(frozen=True, slots=True)
class Publisher:
    """Supplied by current enrollment, never by an advertised operation."""

    route: Route
    uid: int

    def __post_init__(self) -> None:
        check(type(self.uid) is int and 0 < self.uid < 2**32 - 1)

    def endpoint(self, root: Path, administrator: int) -> Path:
        info = root.lstat()
        check(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == administrator
            and not info.st_mode & 0o022
        )
        check(root.resolve(strict=True) == root)
        directory = root / str(self.route.owner)
        info = directory.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == self.uid and not info.st_mode & 0o022)
        path = directory / "operations.sock"
        info = path.lstat()
        check(stat.S_ISSOCK(info.st_mode) and info.st_uid == self.uid and info.st_nlink == 1)
        return path


def credentials(peer: socket.socket) -> Credentials:
    check(peer.family == socket.AF_UNIX and peer.type == socket.SOCK_SEQPACKET)
    pid, uid, gid = CREDENTIALS.unpack(
        peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, CREDENTIALS.size)
    )
    check(pid > 0)
    return pid, uid, gid


def receive(peer: socket.socket, limit: int, *, server: bool) -> bytes:
    """Check each packet too. An activated publisher can have a different PID."""
    check(peer.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1)
    peer_id = credentials(peer)
    raw, controls, flags, _ = peer.recvmsg(
        limit, socket.CMSG_SPACE(CREDENTIALS.size), socket.MSG_CMSG_CLOEXEC
    )
    for level, kind, body in controls:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            for (fd,) in struct.iter_unpack("i", body):
                os.close(fd)
    check(not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) and len(controls) == 1)
    level, kind, body = controls[0]
    check(
        level == socket.SOL_SOCKET
        and kind == socket.SCM_CREDENTIALS
        and len(body) == CREDENTIALS.size
    )
    sender = CREDENTIALS.unpack(body)
    check(sender == peer_id if server else sender[1] == peer_id[1])
    check(bool(raw))
    return raw


def serve(
    peer: socket.socket, current: Callable[[str], Publisher], resolve: Resolve, owner: Grantor
) -> None:
    """Handle one accepted connection. The listener must enable SO_PASSCRED before listen."""
    peer.settimeout(5)
    try:
        raw = receive(peer, REQUEST_LIMIT, server=True)
        uid = credentials(peer)[1]
        principal = resolve(uid)
        # The target selects an enrolled route. Dispatch checks the entire envelope.
        publisher = current(name(decode(raw, REQUEST_LIMIT)["target"]))
        check(publisher.uid == os.geteuid())
        response = dispatch(Caller(publisher.route, principal), owner, raw)
    except (KeyError, TypeError, ValueError, RecursionError):
        response = encode({"version": VERSION, "error": "refused"})
    check(peer.send(response) == len(response))


def exchange(
    current: Callable[[], Publisher],
    packet: Message,
    *,
    root: Path = ROOT,
    administrator: int = 0,
    deadline: float | None = None,
) -> Message:
    """Authenticate a fresh endpoint before sending. Never automatically resubmit."""

    def budget() -> float:
        if deadline is None:
            return 5
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        return min(left, 5.0)

    raw = encode(packet, REQUEST_LIMIT)
    sent = decode(raw, REQUEST_LIMIT)
    publisher = current()
    check(all(sent.get(k) == v for k, v in publisher.route.envelope().items()))
    path = publisher.endpoint(root, administrator)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
        peer.settimeout(budget())
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        peer.connect(str(path))
        check(credentials(peer)[1] == publisher.uid and publisher == current())
        try:
            peer.settimeout(budget())
            check(peer.send(raw) == len(raw))
            peer.settimeout(budget())
            reply = receive(peer, LIMIT, server=False)
            if reply != encode({"version": VERSION, "error": "refused"}):
                result = validate(sent, reply)
                check(publisher == current())
                return result
        except (KeyError, ValueError, TypeError, RecursionError, OSError):
            raise Indeterminate("Read back the request from its grantor") from None
        raise Refused
