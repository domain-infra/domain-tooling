"""A System publisher can relay only typed requests to its enrolled local owner."""

import os
import socket
import stat
from dataclasses import dataclass
from pathlib import Path

from domain_delegation import (
    LIMIT,
    REQUEST_LIMIT,
    Caller,
    Indeterminate,
    Invocation,
    Operation,
    Route,
    Ticket,
    encode,
    validate,
)
from domain_delegation.publisher import Service
from domain_delegation.schema import Message, Refused, check, mapping, sequence

SYSTEM = Path("/opt/domain-owners")


@dataclass(frozen=True, slots=True)
class Relay:
    """Discovery and enforcement both run at the owner. Keep this side free of grantor dependencies."""

    service: Service
    directory: Path = SYSTEM

    def endpoint(self, route: Route) -> tuple[Path, os.stat_result]:
        check(self.service.lookup(route.target).route == route)
        info = self.directory.lstat()
        check(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022)
        check(self.directory.resolve(strict=True) == self.directory)
        # The host's root identity may be unmapped inside the System.
        check(bool(os.statvfs(self.directory).f_flag & os.ST_RDONLY))
        path = self.directory / (route.resource + ".sock")
        entry = path.lstat()
        check(stat.S_ISSOCK(entry.st_mode) and entry.st_nlink == 1)
        check((entry.st_uid, entry.st_gid) == (info.st_uid, info.st_gid))
        return path, entry

    def forward(self, caller: Caller, packet: Message) -> object:
        wire = encode(packet, REQUEST_LIMIT)
        route = caller.route
        path, original = self.endpoint(route)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
            peer.settimeout(4)
            peer.connect(str(path))
            check(os.path.samestat(original, self.endpoint(route)[1]))
            try:
                check(peer.send(wire) == len(wire))
                reply = peer.recv(LIMIT + 1)
                check(os.path.samestat(original, self.endpoint(route)[1]))
                if reply != encode({"version": 1, "error": "refused"}):
                    return validate(packet, reply)["result"]
            except (KeyError, OSError, ValueError, TypeError, RecursionError):
                raise Indeterminate from None
            raise Refused

    def describe(self, caller: Caller) -> tuple[Operation, ...]:
        result = self.forward(caller, caller.query())
        return tuple(Operation(mapping(item)) for item in sequence(result))

    def authorize(self, request: Invocation) -> bool:
        # Check the current route and terms here. Only the grantor can authorize the consumer.
        route = request.ticket.caller.route
        return (
            self.service.lookup(route.target).route == route
            and request.offer.bind(dict(request.terms)) == request.terms
        )

    def request(self, request: Invocation) -> Message:
        check(self.authorize(request))
        caller = request.ticket.caller
        packet = caller.request(
            request.ticket.identifier, request.offer, request.consumer, dict(request.terms)
        )
        return mapping(self.forward(caller, packet))

    def status(self, ticket: Ticket) -> Message:
        caller = ticket.caller
        return mapping(self.forward(caller, caller.query("status", ticket.identifier)))

    def cancel(self, ticket: Ticket) -> Message:
        caller = ticket.caller
        return mapping(self.forward(caller, caller.query("cancel", ticket.identifier)))
