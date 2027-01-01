"""Bounded authenticated statements shared by discovery consumers and publishers."""

import base64
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, cast

from domain_config import Invalid, signature

MAX_STATEMENT = 128 * 1024
Purpose = Literal["request", "grant", "record"]


def check(condition: bool) -> None:
    if not condition:
        raise Invalid("Invalid domain statement")


def positive(value: int) -> bool:
    return type(value) is int and 0 < value < 2**63


def encode(data: bytes) -> str:
    check(0 < len(data) <= MAX_STATEMENT)
    return base64.b64encode(data).decode("ascii")


def decode(value: str) -> bytes:
    check(type(value) is str and 0 < len(value) <= 2 * MAX_STATEMENT)
    try:
        data = base64.b64decode(value, validate=True)
    except ValueError:
        raise Invalid("Invalid domain encoding") from None
    check(encode(data) == value)
    return data


def canonical(value: object) -> bytes:
    try:
        data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
            "ascii"
        )
    except (TypeError, ValueError, RecursionError):
        raise Invalid("Invalid domain encoding") from None
    check(0 < len(data) <= MAX_STATEMENT)
    return data


def unpack(data: bytes) -> dict[str, object]:
    check(0 < len(data) <= MAX_STATEMENT)
    try:
        result: object = json.loads(data.decode("ascii"))
    except (ValueError, RecursionError):
        raise Invalid("Invalid domain encoding") from None
    check(type(result) is dict and canonical(result) == data)
    return cast(dict[str, object], result)


@dataclass(frozen=True)
class Signer:
    key: Path
    tool: Path

    def sign(self, purpose: Purpose, fields: dict[str, object]) -> bytes:
        body = canonical({"purpose": purpose, "version": 1, "fields": fields})
        token = signature(body, self.key, self.tool, purpose=purpose)
        return canonical({"statement": encode(body), "signature": encode(token)})


@dataclass(frozen=True)
class Verifier:
    public: Path
    tool: Path

    def verify(self, purpose: Purpose, wire: bytes) -> dict[str, object]:
        envelope = unpack(wire)
        check(set(envelope) == {"statement", "signature"})
        body = decode(cast(str, envelope["statement"]))
        token = decode(cast(str, envelope["signature"]))
        check(len(token) <= 2048)
        signature(body, self.public, self.tool, token)
        parsed = unpack(body)
        check(set(parsed) == {"purpose", "version", "fields"} and parsed["purpose"] == purpose)
        check(
            type(parsed["version"]) is int
            and parsed["version"] == 1
            and type(parsed["fields"]) is dict
        )
        return cast(dict[str, object], parsed["fields"])
