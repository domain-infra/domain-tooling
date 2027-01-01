"""One fresh System membership observation over an owner-specific local channel."""

import json
import socket
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import cast
from uuid import UUID, uuid4

from domain_approvals import Refused, canonical, check, identity

LIMIT = 64 * 1024
TIMEOUT = 3
CREDENTIALS = struct.Struct("3i")


@dataclass(frozen=True, slots=True)
class Scope:
    owner: UUID
    group: UUID

    def __post_init__(self) -> None:
        identity(self.owner)
        identity(self.group)
        check(self.owner != self.group)

    def encode(self, challenge: bytes, members: dict[UUID, int]) -> bytes:
        """The request contains only a nonce. Both ends fix the scope independently."""
        check(len(challenge) == 16 and any(challenge))
        check(len(set(members.values())) == len(members))
        for person, uid in members.items():
            identity(person)
            check(person != self.group and type(uid) is int and 1000 <= uid < 60000)
        message = {
            "version": 1,
            "owner": str(self.owner),
            "group": str(self.group),
            "challenge": challenge.hex(),
            "members": {str(person): uid for person, uid in members.items()},
        }
        packet = canonical(message).encode("ascii")
        check(len(packet) <= LIMIT)
        return packet

    def decode(self, challenge: bytes, packet: bytes) -> dict[UUID, int]:
        check(0 < len(packet) <= LIMIT)
        try:
            data: object = json.loads(packet.decode("ascii"))
            check(type(data) is dict)
            raw = cast(dict[str, object], data)["members"]
            check(type(raw) is dict)
            members = {UUID(k): v for k, v in cast(dict[str, int], raw).items()}
            # Exact re-encoding rejects duplicate keys, extras and alternate UUID spellings.
            check(packet == self.encode(challenge, members))
            return members
        except (KeyError, ValueError, TypeError, RecursionError):
            raise Refused("Invalid membership response") from None

    def current(self, endpoint: Path, *, issuer_uid: int) -> dict[UUID, int]:
        """Use a protected socket path and the issuer's UID in the caller's namespace."""
        return self.decode(*observe(endpoint, issuer_uid=issuer_uid))


def observe(endpoint: Path, *, issuer_uid: int, selector: bytes = b"") -> tuple[bytes, bytes]:
    """Send a fresh challenge and optional selector. Check the fixed scope in the reply."""
    check(endpoint.is_absolute() and type(issuer_uid) is int and issuer_uid >= 0)
    check(type(selector) is bytes and len(selector) in (0, 4, 16))
    challenge = uuid4().bytes
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
            deadline = time.monotonic() + TIMEOUT
            peer.settimeout(TIMEOUT)
            peer.connect(str(endpoint))
            credentials = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, CREDENTIALS.size)
            _, uid, _ = CREDENTIALS.unpack(credentials)
            check(uid == issuer_uid)
            peer.sendall(challenge + selector)
            peer.shutdown(socket.SHUT_WR)
            result = bytearray()
            while len(result) <= LIMIT:
                remaining = deadline - time.monotonic()
                check(remaining > 0)
                peer.settimeout(remaining)
                chunk = peer.recv(LIMIT + 1 - len(result))
                if not chunk:
                    return challenge, bytes(result)
                result.extend(chunk)
    except OSError:
        raise Refused("Membership unavailable") from None
    raise Refused("Oversize membership response")
