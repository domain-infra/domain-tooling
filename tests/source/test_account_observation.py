"""One current individual per lookup. No identity supplied in the operation is trusted."""

import os
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from domain_delegation import decode, encode
from domain_delegation.accounts import Account, Lookup
from domain_delegation.owner import User
from domain_delegation.transport import Publisher

from tools.installed_fulfillment import ACTOR, CALLER

PUBLISHER = Publisher(CALLER.route, 60002)
HUMAN = Account(1200, User(ACTOR, False))
NONCE = uuid4().bytes


@pytest.mark.parametrize("subject", [1200, ACTOR])
@pytest.mark.parametrize("agent", [True, False])
def test_single_active_account(subject: int | UUID, agent: bool):
    lookup = Lookup(PUBLISHER, subject)
    assert Lookup.parse(PUBLISHER, lookup.selector()) == lookup
    account = Account(1200, User(ACTOR, agent))
    assert lookup.verify(NONCE, lookup.reply(NONCE, account)) == account
    assert lookup.verify(NONCE, lookup.reply(NONCE, None)) is None
    with pytest.raises(ValueError):
        lookup.reply(NONCE, Account(1201, User(uuid4(), agent)))


@pytest.mark.parametrize(
    "selector",
    [
        b"",
        b"x",
        bytes(4),
        bytes(16),
        bytes(17),
        (60000).to_bytes(4),
        (999).to_bytes(4),
        PUBLISHER.route.owner.bytes,
    ],
)
def test_invalid_selector(selector: bytes):
    with pytest.raises(ValueError):
        Lookup.parse(PUBLISHER, selector)


@pytest.mark.parametrize("reply", [HUMAN, None])
def test_cannot_replay_or_move_evidence(reply: Account | None):
    lookup = Lookup(PUBLISHER, ACTOR)
    packet = lookup.reply(NONCE, reply)
    for other in (
        replace(lookup, subject=1200),
        replace(lookup, subject=uuid4()),
        Lookup(replace(PUBLISHER, uid=60003), ACTOR),
        Lookup(Publisher(replace(CALLER.route, generation=uuid4()), PUBLISHER.uid), ACTOR),
        Lookup(Publisher(replace(CALLER.route, target="alternate"), PUBLISHER.uid), ACTOR),
    ):
        with pytest.raises(ValueError):
            other.verify(NONCE, packet)
    with pytest.raises(ValueError):
        lookup.verify(uuid4().bytes, packet)
    with pytest.raises(ValueError):
        lookup.verify(NONCE, encode(decode(packet) | {"extra": False}))


def test_excludes_service_and_invalid_kind():
    lookup = Lookup(PUBLISHER, HUMAN.uid)
    with pytest.raises(ValueError):
        lookup.reply(NONCE, Account(HUMAN.uid, User(PUBLISHER.route.owner, False)))
    raw = lookup.reply(NONCE, HUMAN)
    with pytest.raises(ValueError):
        lookup.verify(NONCE, raw.replace(b"false", b"1"))


def test_authenticated_stream(tmp_path: Path):
    path = tmp_path / "issuer"
    with socket.socket(socket.AF_UNIX) as listener, ThreadPoolExecutor(1) as pool:
        listener.bind(str(path))
        listener.listen()
        listener.settimeout(3)

        def serve(answer: Account | None, replay: bytes = b"") -> bytes:
            with listener.accept()[0] as peer:
                peer.settimeout(3)
                raw = peer.recv(33, socket.MSG_WAITALL)
                if not raw:
                    return b""
                lookup = Lookup.parse(PUBLISHER, raw[16:])
                response = replay or lookup.reply(raw[:16], answer)
                peer.sendall(response)
                return response

        job = pool.submit(serve, HUMAN)
        assert Lookup(PUBLISHER, 1200).current(path, issuer_uid=os.getuid()) == HUMAN
        replay = job.result()
        job = pool.submit(serve, None, replay)
        with pytest.raises(OSError):
            Lookup(PUBLISHER, 1200).current(path, issuer_uid=os.getuid())
        job.result()
        job = pool.submit(serve, None)
        assert Lookup(PUBLISHER, ACTOR).current(path, issuer_uid=os.getuid()) is None
        job.result()
        job = pool.submit(serve, HUMAN)
        with pytest.raises(OSError):
            Lookup(PUBLISHER, ACTOR).current(path, issuer_uid=os.getuid() + 1)
        assert not job.result()
    with pytest.raises(OSError):
        Lookup(PUBLISHER, ACTOR).current(path, issuer_uid=os.getuid())
