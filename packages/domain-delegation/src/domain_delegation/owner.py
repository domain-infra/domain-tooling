"""One authenticated owner socket for the publisher, System, collectors and users."""

import json
import socket
from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

from domain_approvals import Respondent, identity
from domain_approvals.client import fields
from domain_approvals.eligibility import LIMIT as PROJECTION_LIMIT

from domain_delegation import REQUEST_LIMIT, Caller, Indeterminate, Route, decode, dispatch, encode
from domain_delegation.fulfillment import Grantor
from domain_delegation.schema import Message, Refused, check, key, mapping, name, natural
from domain_delegation.transport import credentials, receive


@dataclass(frozen=True, slots=True)
class Channels:
    """UIDs in the resource host's namespace. Every service needs a distinct identity."""

    route: Route
    publisher: int
    system: int
    collectors: tuple[tuple[int, UUID], ...] = ()

    def __post_init__(self) -> None:
        check(type(self.route) is Route and type(self.collectors) is tuple)
        uids = {self.publisher, self.system}
        check(len(uids) == 2)
        collectors: set[UUID] = set()
        for item in self.collectors:
            check(type(item) is tuple and len(item) == 2)
            uid, collector = item
            identity(collector)
            check(
                uid not in uids and collector not in collectors and collector != self.route.owner
            )
            uids.add(uid)
            collectors.add(collector)
        check(all(type(uid) is int and 0 < uid < 2**32 - 1 and uid != 65534 for uid in uids))


@dataclass(frozen=True, slots=True)
class User:
    """Resolve the actual active account, including its kind, before looking at the message."""

    individual: UUID
    agent: bool

    def __post_init__(self) -> None:
        identity(self.individual)
        check(type(self.agent) is bool)


@dataclass(frozen=True, slots=True)
class Endpoint:
    """The installer supplies current enrollment, identity resolution and fixed owner handlers."""

    channels: Channels
    grantor: Grantor
    current: Callable[[], Channels]
    resolve: Callable[[int], User]
    operate: Callable[[Caller, Message], Message]
    system_query: Callable[[Message], Message]
    lookup: Callable[[UUID], User | None] | None = None

    def __post_init__(self) -> None:
        check(self.channels.route.owner == self.grantor.owner)

    def _agent_notice(self, packet: Message) -> Message:
        """Project one reference for the enrolled System without impersonating a reviewer."""
        route = self.channels.route
        person = key(packet["individual"])
        check(person != route.owner and person not in dict(self.channels.collectors).values())
        header: Message = {
            "version": 2,
            "target": route.target,
            "resource": route.resource,
            "owner": str(route.owner),
            "challenge": str(key(packet["challenge"])),
            "individual": str(person),
        }
        check(natural(packet["version"]) == 2 and packet == header | {"command": "agent-notice"})
        if self.lookup is None:
            raise Refused
        user = self.lookup(person)
        if user is None:
            return header | {"pending": None}
        check(user == User(person, True))
        request = self.grantor.first_notice(route, person)
        pending = (
            None
            if request is None
            else {
                "id": str(request.identifier),
                "created": request.created,
                "expires": request.expires,
            }
        )
        return header | {"pending": pending}

    def _answer(self, uid: int, raw: bytes) -> bytes:
        assignment = self.channels
        check(assignment == self.current())
        route = assignment.route
        if uid == assignment.publisher:
            packet = decode(raw, REQUEST_LIMIT)
            caller = Caller(route, key(packet["identity"]))
            return dispatch(caller, self.grantor, raw)
        if uid == assignment.system:
            packet = decode(raw, PROJECTION_LIMIT)
            if packet.get("command") == "agent-notice":
                return encode(self._agent_notice(packet), 1024)
            check(packet.get("command") in ("check-coverage", "check-reviewers"))
            return encode(self.system_query(packet))
        check(type(uid) is int and 0 < uid < 2**32 - 1 and uid != 65534)
        # The System's resource CLI uses ordinary JSON. Still reject duplicate fields.
        packet = mapping(json.loads(raw.decode("ascii"), object_pairs_hook=fields))
        collectors = dict(assignment.collectors)
        collector = collectors.get(uid)
        if collector is not None:
            check("review" in packet)
            respondent = Respondent(key(packet["identity"]), collector)
        else:
            user = self.resolve(uid)
            check(user.individual not in collectors.values() and user.individual != route.owner)
            if "review" not in packet:
                check(
                    packet.keys()
                    == {"version", "command", "action", "identity", "resource", "id", "operation"}
                )
                check(
                    natural(packet["version"]) == 1
                    and packet["command"] == "admin"
                    and packet["action"] == "run"
                )
                check(
                    packet["identity"] == str(user.individual)
                    and packet["resource"] == route.resource
                )
                key(packet["id"])
                name(packet["operation"])
                check(assignment == self.current())
                try:
                    reply = self.operate(Caller(route, user.individual), dict(packet))
                    check(
                        type(reply["result"]) is bool
                        and reply == packet | {"result": reply["result"]}
                        and natural(reply["version"]) == 1
                    )
                    return encode(reply, REQUEST_LIMIT)
                except (ValueError, KeyError, TypeError, RecursionError):
                    # Only the implementation knows whether the effect has already happened.
                    raise Indeterminate from None
            check(user.agent)
            respondent = Respondent(user.individual)
        check(assignment == self.current())
        return encode(self.grantor.review(respondent, packet, route=route), REQUEST_LIMIT)

    def serve(self, peer: socket.socket) -> None:
        """Call with one accepted connection. Close on uncertainty, without resubmission."""
        peer.settimeout(5)
        try:
            uid = credentials(peer)[1]
            limit = PROJECTION_LIMIT if uid == self.channels.system else REQUEST_LIMIT
            raw = receive(peer, limit, server=True)
            reply = self._answer(uid, raw)
        except (KeyError, ValueError, TypeError, RecursionError):
            reply = encode({"version": 1, "error": "refused"})
        else:
            if self.channels != self.current():
                raise Indeterminate
        check(peer.send(reply) == len(reply))
