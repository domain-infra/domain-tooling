"""Shared version 1 offer and result schemas for publishers and clients."""

import re
from typing import cast
from uuid import UUID

type Message = dict[str, object]
type Terms = tuple[tuple[str, str | int], ...]
NAME = re.compile(r"[a-z][a-z0-9-]{0,47}")
RESERVED = frozenset(
    {
        "identity",
        "owner",
        "consumer",
        "revision",
        "operation",
        "target",
        "resource",
        "version",
        "command",
        "action",
        "id",
        "generation",
        "terms",
    }
)


class Refused(ValueError):
    """A rejection never includes caller input."""


def check(condition: bool) -> None:
    if not condition:
        raise Refused("Delegated operation refused")


def key(value: object) -> UUID:
    if type(value) is not str:
        raise Refused
    identifier = UUID(value)
    check(str(identifier) == value and identifier.int > 0)
    return identifier


def name(value: object) -> str:
    if type(value) is not str or not NAME.fullmatch(value):
        raise Refused
    return value


def mapping(value: object) -> Message:
    if type(value) is not dict:
        raise Refused
    return cast(Message, value)


def sequence(value: object, limit: int | None = None) -> list[object]:
    if type(value) is not list or (limit is not None and len(cast(list[object], value)) > limit):
        raise Refused
    return cast(list[object], value)


def natural(value: object) -> int:
    if type(value) is not int or not 0 <= value < 2**63:
        raise Refused
    return value


def validate_field(data: object) -> None:
    item = mapping(data)
    kind = name(item["type"])
    if kind == "choice":
        check(item.keys() == {"type", "options"})
        options = sequence(item["options"], 32)
        check(bool(options) and len(set(map(name, options))) == len(options))
    elif kind == "fixed":
        # An owner-published public identifier, never a free-form input.
        check(item.keys() == {"type", "value"})
        value = item["value"]
        check(
            type(value) is str and re.fullmatch(r"[a-z0-9][a-z0-9.:-]{0,252}", value) is not None
        )
    elif kind == "integer":
        check(
            item.keys() == {"type", "min", "max"} and natural(item["min"]) <= natural(item["max"])
        )
    else:
        check(item.keys() == {"type"} and kind in {"name", "uuid", "commit"})


def validate_offer(item: Message) -> str:
    check(
        item.keys()
        == {
            "operation",
            "revision",
            "description",
            "responsible",
            "eligibility",
            "approval",
            "lifetime",
            "renewable",
            "inputs",
            "requires",
        }
    )
    operation = name(item["operation"])
    key(item["revision"])
    label = item["description"]
    check(type(label) is str and label.isascii() and label.isprintable() and 0 < len(label) <= 160)
    responsible = mapping(item["responsible"])
    check(responsible.keys() == {"kind", "id"} and responsible["kind"] in ("user", "group"))
    key(responsible["id"])
    check(item["eligibility"] in ("active", "requestable", "ineligible"))
    check(item["approval"] in ("standing", "required"))
    check(item["lifetime"] in ("lease", "durable", "once") and type(item["renewable"]) is bool)
    inputs = mapping(item["inputs"])
    check(len(inputs) <= 16)
    for field, schema in inputs.items():
        check(name(field) not in RESERVED)
        validate_field(schema)
    if item["lifetime"] == "lease":
        duration = mapping(inputs["seconds"])
        check(duration["type"] == "integer" and natural(duration["min"]) > 0)
    else:
        check("seconds" not in inputs and not item["renewable"])
    edges: set[tuple[str, str]] = set()
    for prerequisite in sequence(item["requires"], 16):
        edge = mapping(prerequisite)
        check(edge.keys() == {"target", "operation"})
        pair = name(edge["target"]), name(edge["operation"])
        check(pair not in edges)
        edges.add(pair)
    return operation


def validate_result(item: Message) -> None:
    check(
        item.keys()
        == {"operation", "revision", "consumer", "state", "reference", "deadline", "use"}
    )
    key(item["consumer"])
    key(item["revision"])
    name(item["operation"])
    state = name(item["state"])
    check(
        state
        in {
            "pending",
            "blocked",
            "approved",
            "provisioning",
            "active",
            "denied",
            "cancelled",
            "expired",
            "revoked",
            "reconcile",
            "released",
        }
    )
    if item["deadline"] is not None:
        check(natural(item["deadline"]) > 0)
    if state in {"pending", "blocked", "approved", "provisioning"} or item["use"] == "lease":
        check(item["deadline"] is not None)
    if state == "active":
        key(item["reference"])
        check(
            item["use"]
            in ("binding", "lease", "enrollment", "service", "repository", "deployment")
        )
    else:
        check(item["reference"] is None and item["use"] is None)


def bind(inputs: Message, terms: Message) -> Terms:
    """Bind all and only the declared fields from a validated offer."""
    check(inputs.keys() == terms.keys())
    result: list[tuple[str, str | int]] = []
    for field in sorted(inputs):
        schema = mapping(inputs[field])
        kind = schema["type"]
        value = terms[field]
        if kind == "integer":
            number = natural(value)
            check(natural(schema["min"]) <= number <= natural(schema["max"]))
            result.append((field, number))
            continue
        if type(value) is not str:
            raise Refused
        if kind == "choice":
            check(value in sequence(schema["options"], 32))
        elif kind == "fixed":
            check(value == schema["value"])
        elif kind == "name":
            name(value)
        elif kind == "uuid":
            key(value)
        else:
            check(kind == "commit" and re.fullmatch("[0-9a-f]{40}", value) is not None)
        result.append((field, value))
    return tuple(result)
