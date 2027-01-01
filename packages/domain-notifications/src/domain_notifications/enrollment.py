"""Owner-only control for private ntfy subscriptions. The peer authenticates the caller."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID, uuid4

from domain_config.statements import check

from .event import clock, valid

type Message = dict[str, object]
type Exchange = Callable[[Message], Message]
VERSION = 1
SETUP_SECONDS = 300


def topic(route: UUID) -> str:
    valid(route)
    return "d" + route.hex


def subscriber(route: UUID) -> str:
    return "u" + topic(route)[1:]


@dataclass(frozen=True, slots=True, repr=False)
class Subscription:
    route: UUID
    password: str

    def __post_init__(self) -> None:
        valid(self.route)
        check(
            type(self.password) is str and bool(re.fullmatch("[A-Za-z0-9_-]{43}", self.password))
        )

    @property
    def topic(self) -> str:
        return topic(self.route)

    @property
    def username(self) -> str:
        return subscriber(self.route)


class Provider(Protocol):
    def issue(self, subject: UUID, request: UUID, issued: int) -> Subscription: ...
    def activate(self, subject: UUID, route: UUID) -> None: ...
    def revoke(self, subject: UUID, route: UUID) -> None: ...


def _key(value: object) -> UUID:
    if type(value) is not str:
        raise ValueError
    parsed = UUID(value)
    valid(parsed)
    check(str(parsed) == value)
    return parsed


def _time(value: object) -> int:
    if type(value) is not int:
        raise ValueError
    clock(value)
    return value


def handle(
    packet: Message, provider: Provider, publish: Callable[[UUID, UUID, UUID, bytes, int], None]
) -> Message:
    """Reject unknown fields before provisioning, publishing or changing access."""
    data = packet.copy()
    action = data.pop("action", None)
    check(type(data.get("version")) is int and data.pop("version") == VERSION)
    subject = _key(data.pop("identity", None))
    request = _key(data.pop("request", None))
    result: Message = {
        "version": VERSION,
        "identity": str(subject),
        "request": str(request),
        "action": action,
    }
    if action == "issue":
        check(data.keys() == {"issued"})
        sub = provider.issue(subject, request, _time(data["issued"]))
        return dict(result, device=str(sub.route), password=sub.password)
    route = _key(data.pop("device", None))
    if action == "challenge":
        check(data.keys() == {"proof", "expires"})
        proof = data["proof"]
        if type(proof) is not str or not re.fullmatch("[a-f0-9]{64}", proof):
            raise ValueError
        publish(subject, route, request, bytes.fromhex(proof), _time(data["expires"]))
    else:
        check(not data)
        if action == "activate":
            provider.activate(subject, route)
        elif action == "withdraw":
            provider.revoke(subject, route)
        else:
            raise ValueError
    return dict(result, device=str(route))


@dataclass(frozen=True, slots=True)
class Client:
    exchange: Exchange

    def issue(self, subject: UUID, issued: int) -> Subscription:
        base = _header("issue", subject, uuid4())
        reply = self.exchange(dict(base, issued=issued))
        device = _key(reply.pop("device", None))
        password = reply.pop("password", None)
        if type(password) is not str:
            raise ValueError
        _confirm(base, reply)
        return Subscription(device, password)

    def challenge(
        self, subject: UUID, device: UUID, version: UUID, proof: bytes, expires: int
    ) -> None:
        base = dict(_header("challenge", subject, version), device=str(device))
        _confirm(base, self.exchange(dict(base, proof=proof.hex(), expires=expires)))

    def activate(self, subject: UUID, device: UUID) -> None:
        self._change("activate", subject, device)

    def withdraw(self, subject: UUID, device: UUID) -> None:
        self._change("withdraw", subject, device)

    def _change(self, action: str, subject: UUID, device: UUID) -> None:
        base = dict(_header(action, subject, uuid4()), device=str(device))
        _confirm(base, self.exchange(base.copy()))


def _header(action: str, subject: UUID, request: UUID) -> Message:
    return {
        "version": VERSION,
        "identity": str(subject),
        "request": str(request),
        "action": action,
    }


def _confirm(base: Message, reply: Message) -> None:
    check(type(reply.get("version")) is int and reply == base)
