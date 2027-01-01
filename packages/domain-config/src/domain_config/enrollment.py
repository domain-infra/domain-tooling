"""Authenticate enrollment against independent policy, then seal opaque access material."""

import hashlib
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from domain_config import NAME
from domain_config.age import seal, unseal
from domain_config.statements import (
    Signer,
    Verifier,
    canonical,
    check,
    decode,
    encode,
    positive,
    unpack,
)

ID = re.compile("[0-9a-f]{32}")
CAPABILITY = re.compile(r"[a-z][a-z0-9-]{0,47}\.[a-z][a-z0-9-]{0,47}")
WINDOW = 900
MAX_GRANT = 16384


@dataclass(frozen=True)
class Binding:
    """An independently authorized, stable subject and exact access profile."""

    domain: str
    subject: str
    recipient: str
    grants: tuple[str, ...]

    def fields(self) -> dict[str, object]:
        check(NAME.fullmatch(self.domain) is not None and ID.fullmatch(self.subject) is not None)
        check(re.fullmatch("age1[a-z0-9]{58}", self.recipient) is not None)
        check(0 < len(self.grants) <= 32 and tuple(sorted(set(self.grants))) == self.grants)
        check(all(CAPABILITY.fullmatch(item) is not None for item in self.grants))
        return {
            "domain": self.domain,
            "subject": self.subject,
            "recipient": self.recipient,
            "grants": list(self.grants),
        }

    def request(self, signer: Signer, now: int) -> bytes:
        check(positive(now) and positive(now + WINDOW))
        return signer.sign(
            "request", {**self.fields(), "nonce": secrets.token_hex(16), "issued": now}
        )

    def authenticate(self, wire: bytes, participant: Verifier, now: int) -> str:
        fields = participant.verify("request", wire)
        digest = hashlib.sha256(canonical(fields)).hexdigest()
        issued = cast(int, fields.pop("issued", None))
        nonce = fields.pop("nonce", None)
        check(type(nonce) is str and ID.fullmatch(nonce) is not None)
        check(positive(now) and positive(issued) and issued <= now < issued + WINDOW)
        check(fields == self.fields())
        return digest


@dataclass(frozen=True)
class Access:
    serial: int
    credential: bytes = field(repr=False)


def approve(
    binding: Binding,
    request: bytes,
    participant: Verifier,
    owner: Signer,
    age: Path,
    access: Access,
    now: int,
) -> bytes:
    """Seal an already authorized grant. The owner records request consumption."""
    digest = binding.authenticate(request, participant, now)
    check(positive(access.serial) and 0 < len(access.credential) <= MAX_GRANT)
    payload = canonical(
        {"serial": access.serial, "request": digest, "access": encode(access.credential)}
    )
    encrypted = seal(age, binding.recipient, payload)
    return owner.sign("grant", {"request": digest, "sealed": encode(encrypted)})


def apply(
    binding: Binding,
    request: bytes,
    participant: Verifier,
    owner: Verifier,
    age: Path,
    identity: Path,
    grant: bytes,
    *,
    after: int,
    now: int,
) -> Access:
    """Check the outstanding request and high-water mark before replacing access."""
    digest = binding.authenticate(request, participant, now)
    fields = owner.verify("grant", grant)
    check(set(fields) == {"request", "sealed"} and fields["request"] == digest)
    check(identity.is_absolute() and identity.resolve() == identity)
    cipher = decode(cast(str, fields["sealed"]))
    result = unpack(unseal(age, identity, cipher))
    check(set(result) == {"serial", "request", "access"} and result["request"] == digest)
    serial = cast(int, result["serial"])
    check(positive(serial) and type(after) is int and 0 <= after < serial)
    credential = decode(cast(str, result["access"]))
    check(len(credential) <= MAX_GRANT)
    return Access(serial, credential)
