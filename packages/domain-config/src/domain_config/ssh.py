"""Public SSH enrollment values shared by clients and resource owners."""

import base64
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Self

from domain_config import Invalid
from domain_config.statements import check


def public_key(value: object) -> str:
    """Accept a single canonical Ed25519 public record without options or comment."""
    if type(value) is not str:
        raise Invalid
    kind, separator, body = value.partition(" ")
    check(kind == "ssh-ed25519" and separator == " " and len(body) == 68)
    try:
        wire = base64.b64decode(body, validate=True)
    except ValueError:
        raise Invalid from None
    check(len(wire) == 51 and wire.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20"))
    return value


@dataclass(frozen=True, slots=True)
class Destination:
    """A canonical numeric address and port supplied by an enrollment authority."""

    address: str
    port: int

    def __post_init__(self) -> None:
        check(type(self.address) is str and "%" not in self.address)
        try:
            address = ip_address(self.address)
        except ValueError:
            raise Invalid from None
        check(
            str(address) == self.address
            and not address.is_multicast
            and not address.is_unspecified
        )
        check(type(self.port) is int and 0 < self.port < 65536)

    @classmethod
    def parse(cls, address: object, port: object) -> Self:
        if type(address) is not str or type(port) is not int:
            raise Invalid
        return cls(address, port)
