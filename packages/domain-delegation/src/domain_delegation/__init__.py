"""Typed local operations at a single enrolled grantor. Policy and effects stay with the owner."""

import json
from dataclasses import dataclass, field
from functools import partial
from typing import Protocol
from uuid import UUID

from domain_delegation.schema import (
    Message,
    Refused,
    Terms,
    bind,
    check,
    key,
    mapping,
    name,
    natural,
    sequence,
    validate_offer,
    validate_result,
)

VERSION = 1
LIMIT = 16384
REQUEST_LIMIT = 4096


def _fields(pairs: list[tuple[str, object]]) -> Message:
    result = dict(pairs)
    check(len(result) == len(pairs))
    return result


def encode(data: Message, limit: int = LIMIT) -> bytes:
    raw = json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")
    check(0 < len(raw) <= limit)
    return raw


def decode(raw: bytes, limit: int = LIMIT) -> Message:
    check(0 < len(raw) <= limit)
    try:
        value = mapping(json.loads(raw.decode("ascii"), object_pairs_hook=_fields))
        check(encode(value, limit) == raw)
        return value
    except (ValueError, RecursionError):
        raise Refused from None


@dataclass(frozen=True, slots=True)
class Route:
    """The enrollment generation changes when an endpoint is retired or replaced."""

    owner: UUID
    generation: UUID
    resource: str
    target: str

    def __post_init__(self) -> None:
        for identifier in (self.owner, self.generation):
            check(type(identifier) is UUID and identifier.int > 0)
        name(self.resource)
        name(self.target)

    def envelope(self) -> Message:
        return {
            "owner": str(self.owner),
            "generation": str(self.generation),
            "resource": self.resource,
            "target": self.target,
            "version": VERSION,
        }


@dataclass(frozen=True, slots=True, init=False)
class Operation:
    """Snapshot the entire description, including the nested schemas and policy revision."""

    operation: str
    revision: UUID
    _wire: bytes = field(repr=False)

    def __init__(self, offer: Message):
        wire = encode(offer)
        data = decode(wire)
        object.__setattr__(self, "operation", validate_offer(data))
        object.__setattr__(self, "revision", key(data["revision"]))
        object.__setattr__(self, "_wire", wire)

    def describe(self) -> Message:
        return decode(self._wire)

    def bind(self, terms: Message) -> Terms:
        data = self.describe()
        check(data["eligibility"] in ("active", "requestable"))
        return bind(mapping(data["inputs"]), terms)


@dataclass(frozen=True, slots=True)
class Caller:
    route: Route
    identity: UUID

    def query(self, action: str = "show", identifier: UUID | None = None) -> Message:
        message = self.route.envelope() | {"identity": str(self.identity), "action": action}
        key(message["identity"])
        if action == "show":
            check(identifier is None)
        else:
            check(action in ("request", "status", "cancel") and identifier is not None)
            message["id"] = str(key(str(identifier)))
        return message

    def request(
        self, identifier: UUID, offer: Operation, consumer: UUID, terms: Message
    ) -> Message:
        return self.query("request", identifier) | {
            "operation": offer.operation,
            "revision": str(offer.revision),
            "consumer": str(key(str(consumer))),
            "terms": dict(offer.bind(terms)),
        }


@dataclass(frozen=True, slots=True)
class Ticket:
    caller: Caller
    identifier: UUID


@dataclass(frozen=True, slots=True)
class Invocation:
    ticket: Ticket
    consumer: UUID
    offer: Operation
    terms: Terms


class Indeterminate(RuntimeError):
    """Read the durable ticket before continuing. A request may have taken effect."""


class Grantor(Protocol):
    """Reauthorize against current owner state in the same transaction as each change."""

    def describe(self, caller: Caller) -> tuple[Operation, ...]: ...
    def authorize(self, request: Invocation) -> bool: ...
    def request(self, request: Invocation) -> Message: ...
    def status(self, ticket: Ticket) -> Message: ...
    def cancel(self, ticket: Ticket) -> Message: ...


def _catalog(offers: tuple[Operation, ...]) -> dict[str, Operation]:
    index = {op.operation: op for op in offers}
    check(len(index) == len(offers) <= 32)
    return index


def _header(packet: Message) -> Message:
    header: Message = {
        k: packet[k]
        for k in ("owner", "generation", "target", "resource", "identity", "version", "action")
    }
    if packet["action"] != "show":
        header["id"] = packet["id"]
    return header


def validate(sent: Message, raw: bytes) -> Message:
    """Correlate a single reply. Failure after sending a request requires owner readback."""
    reply = decode(raw)
    check(natural(reply["version"]) == VERSION)
    if reply == {"version": VERSION, "error": "refused"}:
        raise Refused
    header = _header(sent)
    check(reply.keys() == header.keys() | {"result"} and _header(reply) == header)
    if sent["action"] == "show":
        _catalog(tuple(Operation(mapping(o)) for o in sequence(reply["result"], 32)))
    else:
        result = mapping(reply["result"])
        validate_result(result)
        if sent["action"] == "request":
            check(all(result[k] == sent[k] for k in ("operation", "consumer", "revision")))
    return reply


def dispatch(caller: Caller, owner: Grantor, raw: bytes) -> bytes:
    """Use only the caller resolved from current enrollment and kernel credentials."""
    data = decode(raw, REQUEST_LIMIT)
    action = name(data["action"])
    check(natural(data["version"]) == VERSION)
    identifier = None if action == "show" else key(data["id"])
    header = caller.query(action, identifier)
    check(_header(data) == header)
    if action == "request":
        check(data.keys() == header.keys() | {"operation", "revision", "consumer", "terms"})
        operation = name(data["operation"])
        consumer = key(data["consumer"])
        offer = _catalog(owner.describe(caller))[operation]
        check(offer.revision == key(data["revision"]))
        request = Invocation(
            Ticket(caller, key(data["id"])), consumer, offer, offer.bind(mapping(data["terms"]))
        )
        check(owner.authorize(request) is True)
        effect = partial(owner.request, request)
    else:
        check(data.keys() == header.keys())
        if identifier is None:
            offers = [item.describe() for item in _catalog(owner.describe(caller)).values()]
            return encode(header | {"result": offers})
        else:
            ticket = Ticket(caller, identifier)
            effect = partial(owner.status if action == "status" else owner.cancel, ticket)
    try:
        response = encode(header | {"result": effect()})
        validate(data, response)
        return response
    except (KeyError, TypeError, ValueError, RecursionError, OSError):
        raise Indeterminate from None
