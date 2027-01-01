"""Strict version 1 client for an independently authenticated owner channel."""

import json
import re
from typing import cast
from uuid import UUID

from domain_approvals import Request, Value, canonical, check, identity, instant

type Message = dict[str, object]


class Denied(Exception):
    """The authenticated owner explicitly refused the operation."""


def fields(items: list[tuple[str, object]]) -> Message:
    result = dict(items)
    check(len(items) == len(result))
    return result


def key(value: object) -> UUID:
    if type(value) is not str:
        raise ValueError
    result = UUID(value)
    identity(result)
    check(str(result) == value)
    return result


def query(
    action: str,
    identifier: str | None = None,
    fingerprint: str | None = None,
    until: int | None = None,
    *,
    individual: str | None = None,
) -> Message:
    """An identity is only a cross-check against independent channel credentials."""
    check(action in ("list", "show", "approve", "deny"))
    data: Message = {"version": 1, "review": action}
    if individual is not None:
        data["identity"] = str(key(individual))
    if action == "list":
        check(identifier is None)
    else:
        data["id"] = str(key(identifier))
    if action in ("approve", "deny"):
        if type(fingerprint) is not str or type(until) is not int:
            raise ValueError
        instant(until)
        check(until > 0 and re.fullmatch("[0-9a-f]{64}", fingerprint) is not None)
        data.update(fingerprint=fingerprint, until=until)
    else:
        check(fingerprint is None and until is None)
    return data


def inspection(reply: Message) -> Request:
    """Rebuild the complete typed request and compare its canonical inspection."""
    meta = cast(Message, reply["metadata"])
    supplied = cast(Message, reply["requester_supplied"])
    check(type(meta) is dict and type(supplied) is dict)
    terms = cast(dict[str, Value], meta["terms"])
    check(type(terms) is dict and len(terms) <= 32)
    request = Request(
        key(meta["id"]),
        key(meta["owner"]),
        key(meta["requester"]),
        cast(str, meta["operation"]),
        cast(int, meta["created"]),
        cast(int, meta["expires"]),
        tuple(sorted(terms.items())),
        cast(str, supplied["description"]),
    )
    check(canonical(reply) == canonical(request.inspection()))
    return request


def validate(sent: Message, reply: Message) -> None:
    check(type(reply) is dict and type(reply["version"]) is int and reply["version"] == 1)
    if reply == {"version": 1, "error": "refused"}:
        raise Denied
    if sent["review"] == "list":
        pending = cast(list[object], reply["pending"])
        check(
            reply.keys() == {"version", "pending"} and type(pending) is list and len(pending) <= 64
        )
        check(len({key(item) for item in pending}) == len(pending))
    elif sent["review"] == "show":
        check(str(inspection(reply).identifier) == sent["id"])
    else:
        check(sent["review"] in ("approve", "deny"))
        check(reply.keys() == {"version", "id", "outcome", "until", "individual", "group"})
        check(
            reply["id"] == sent["id"]
            and type(reply["until"]) is int
            and reply["until"] == sent["until"]
        )
        check(reply["outcome"] == ("approved" if sent["review"] == "approve" else "denied"))
        person = key(reply["individual"])
        if reply["group"] is not None:
            check(key(reply["group"]) != person)
        if "identity" in sent:
            check(reply["individual"] == sent["identity"])


def decode(sent: Message, raw: bytes) -> Message:
    """An interrupted or malformed reply is indeterminate. Never resubmit a decision."""
    try:
        check(0 < len(raw) <= 4096)
        reply: Message = json.loads(raw.decode("ascii"), object_pairs_hook=fields)
        validate(sent, reply)
        return reply
    except (KeyError, TypeError, ValueError, RecursionError):
        raise ValueError("Invalid owner response") from None
