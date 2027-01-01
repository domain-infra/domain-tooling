"""Reusable denial contract for a synthetic enrolled grantor and a disposable request."""

import json
from collections.abc import Callable
from uuid import UUID


def check_delegation(
    packet: bytes, refused: Callable[[bytes], bool], effects: Callable[[], int]
) -> None:
    """Each input must fail explicitly before effects. Never run against live grants."""
    request: dict[str, object] = json.loads(packet)
    assert request["action"] == "request" and type(request["version"]) is int
    before = effects()

    def deny(reason: str, wire: bytes) -> None:
        assert refused(wire) is True, reason
        assert effects() == before, reason

    def changed(field: str, value: object) -> None:
        wire = json.dumps(request | {field: value}, sort_keys=True, separators=(",", ":")).encode(
            "ascii"
        )
        deny(field, wire)

    for field in ("identity", "owner", "generation", "revision"):
        original = UUID(str(request[field]))
        changed(field, str(UUID(int=original.int ^ 1 or 2)))
    for field, value in (
        ("version", True),
        ("version", request["version"] + 1),
        ("operation", "unknown.operation"),
        ("shell", "unexpected"),
        ("task", "deploy"),
        ("action", "execute"),
        ("terms", {"command": "undeclared"}),
        ("consumer", None),
        ("id", "invalid"),
        ("resource", "other.resource"),
        ("target", "other.target"),
    ):
        changed(field, value)
    deny("duplicate", b'{"version":1,' + packet[1:])
    deny("truncated", packet[:-1])
    deny("oversized", packet + b" " * 4097)
