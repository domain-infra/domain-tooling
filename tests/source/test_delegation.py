"""Exercise the shared wire contract before installing either real participant."""

import array
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

import pytest
from domain_delegation import (
    REQUEST_LIMIT,
    Caller,
    Indeterminate,
    Invocation,
    Operation,
    decode,
    dispatch,
    encode,
    validate,
)
from domain_delegation.schema import Message, Refused, mapping
from domain_delegation.transport import Publisher, exchange, receive, serve
from domain_devtools.delegation import check_delegation

from tools.installed_delegation import (
    ACTOR,
    CALLER,
    CONSUMER,
    OFFER,
    OWNER,
    REQUEST,
    REVIEWER,
    ROUTE,
    LabGrantor,
    current,
    resolve,
)

PACKET = CALLER.request(REQUEST, Operation(OFFER), CONSUMER, {"seconds": 30})


def test_reusable_owner_contract():
    owner = LabGrantor()

    def refused(wire: bytes) -> bool:
        try:
            dispatch(CALLER, owner, wire)
        except (KeyError, ValueError):
            return True
        return False

    check_delegation(encode(PACKET), refused, lambda: len(owner.calls))
    result = validate(PACKET, dispatch(CALLER, owner, encode(PACKET)))
    assert mapping(result["result"])["state"] == "pending"
    assert len(owner.calls) == 1
    call = owner.calls[0]
    assert (
        call.consumer == CONSUMER
        and call.ticket.caller == CALLER
        and call.ticket.identifier == REQUEST
    )
    assert call.offer == Operation(OFFER) and call.terms == (("seconds", 30),)


@pytest.mark.parametrize(
    "terms",
    [
        {},
        {"seconds": True},
        {"seconds": 0},
        {"seconds": 61},
        {"seconds": 1.0},
        {"seconds": 2, "task": "deploy"},
        {"seconds": "30"},
        {"seconds": None},
        [],
    ],
)
def test_invalid_inputs_never_reach_handler(terms: object):
    owner = LabGrantor()
    with pytest.raises(Refused):
        dispatch(CALLER, owner, encode(PACKET | {"terms": terms}))
    assert not owner.calls


def test_unverified_consumer_and_hidden_operation():
    owner = LabGrantor()
    with pytest.raises(Refused):
        dispatch(CALLER, owner, encode(PACKET | {"consumer": str(ACTOR)}))
    unseen = Caller(ROUTE, REVIEWER)
    show = unseen.query()
    assert validate(show, dispatch(unseen, owner, encode(show)))["result"] == []
    with pytest.raises((KeyError, Refused)):
        dispatch(unseen, owner, encode(PACKET | {"identity": str(REVIEWER)}))
    assert not owner.calls


def test_schema_and_policy_are_snapshots():
    raw = Operation(OFFER).describe()
    operation = Operation(raw)
    mapping(mapping(raw["inputs"])["seconds"])["max"] = 600
    operation.describe()["revision"] = str(REQUEST)
    assert operation == Operation(OFFER)
    assert operation.bind({"seconds": 60}) == (("seconds", 60),)
    with pytest.raises(Refused):
        operation.bind({"seconds": 61})
    with pytest.raises(Refused):
        Operation(raw | {"eligibility": "ineligible"}).bind({"seconds": 1})
    with pytest.raises(Refused):
        validate(CALLER.query(), encode(CALLER.query() | {"result": [raw, raw]}))
    with pytest.raises(Refused):
        validate(
            CALLER.query(), encode(CALLER.query() | {"generation": str(ACTOR), "result": [raw]})
        )


@pytest.mark.parametrize(
    ("kind", "good", "bad"),
    [
        ({"type": "name"}, "build", "a/b"),
        ({"type": "uuid"}, str(CONSUMER), str(UUID(int=0))),
        ({"type": "choice", "options": ["read", "write"]}, "read", "none"),
        ({"type": "commit"}, "c" * 40, "HEAD"),
    ],
)
def test_scoped_types(kind: Message, good: str, bad: str):
    offer = Operation(OFFER | {"inputs": {"scope": kind}, "lifetime": "once"})
    assert offer.bind({"scope": good}) == (("scope", good),)
    with pytest.raises(ValueError):
        offer.bind({"scope": bad})


@pytest.mark.parametrize("field", ["command", "owner", "generation", "revision", "consumer"])
def test_reserved_input_names(field: str):
    with pytest.raises(Refused):
        Operation(OFFER | {"inputs": {field: {"type": "name"}}, "lifetime": "once"})


def test_repeated_or_ambiguous_offer():
    edge = {"operation": "allocate", "target": "lab"}
    with pytest.raises(Refused):
        Operation(OFFER | {"requires": [edge, edge]})

    class Ambiguous(LabGrantor):
        def describe(self, caller: Caller) -> tuple[Operation, ...]:
            return super().describe(caller) * 2

    owner = Ambiguous()
    with pytest.raises(Refused):
        dispatch(CALLER, owner, encode(PACKET))
    assert not owner.calls


def test_failure_after_owner_entry_never_becomes_denial():
    class Partial(LabGrantor):
        def request(self, request: Invocation) -> Message:
            return super().request(request) | {"consumer": str(ACTOR)}

    owner = Partial()
    with pytest.raises(Indeterminate):
        dispatch(CALLER, owner, encode(PACKET))
    status = CALLER.query("status", REQUEST)
    assert (
        mapping(validate(status, dispatch(CALLER, owner, encode(status)))["result"])["state"]
        == "pending"
    )
    assert len(owner.calls) == 1


@pytest.mark.parametrize(
    "case", ["truncated", "descriptor", "missing-credentials", "wrong-identity", "oversized"]
)
def test_real_sequenced_packet_failures(case: str):
    owner = LabGrantor()
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with left, right:
        left.settimeout(2)
        if case != "missing-credentials":
            right.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        raw = encode(PACKET)
        if case == "descriptor":
            with open(os.devnull, "rb") as stream:
                left.sendmsg(
                    [raw],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [stream.fileno()]))],
                )
        else:
            if case == "oversized":
                raw += b"x" * REQUEST_LIMIT
            if case == "truncated":
                raw = raw[:-1]
            left.sendall(raw)
        serve(
            right,
            lambda _: current(),
            lambda uid: REVIEWER if case == "wrong-identity" else resolve(uid),
            owner,
        )
        assert decode(left.recv(512)) == {"version": 1, "error": "refused"}
        assert not owner.calls


def test_endpoint_ownership_and_namespace():
    with TemporaryDirectory() as tmp:
        check_namespace(Path(tmp))


def check_namespace(tmp_path: Path) -> None:
    directory = tmp_path / str(OWNER)
    directory.mkdir(mode=0o700)
    path = directory / "operations.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
        peer.bind(str(path))
        uid = os.getuid()
        assert current().endpoint(tmp_path, uid) == path
        with pytest.raises(Refused):
            Publisher(ROUTE, uid + 1).endpoint(tmp_path, uid)
        with pytest.raises(Refused):
            current().endpoint(tmp_path, uid + 1)
        directory.chmod(0o777)
        with pytest.raises(Refused):
            current().endpoint(tmp_path, uid)
        directory.rename(tmp_path / "replacement")
        directory.symlink_to(tmp_path / "replacement")
        with pytest.raises(Refused):
            current().endpoint(tmp_path, uid)


def test_lost_reply_never_resubmits():
    calls: list[bytes] = []
    with (
        TemporaryDirectory() as tmp,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener,
    ):
        root = Path(tmp)
        directory = root / str(OWNER)
        directory.mkdir(mode=0o700)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        listener.settimeout(3)
        listener.bind(str(directory / "operations.sock"))
        listener.listen()

        def drop() -> None:
            with listener.accept()[0] as peer:
                calls.append(receive(peer, REQUEST_LIMIT, server=True))

        with ThreadPoolExecutor(1) as pool:
            job = pool.submit(drop)
            with pytest.raises(Indeterminate):
                exchange(current, PACKET, root=root, administrator=os.getuid())
            job.result()
        assert calls == [encode(PACKET)]
        listener.setblocking(False)
        with pytest.raises(BlockingIOError):
            listener.accept()


def test_enrollment_must_be_current_before_sending():
    changed = Publisher(replace(ROUTE, generation=REVIEWER), os.getuid())
    with pytest.raises(Refused):
        exchange(lambda: changed, PACKET)


@pytest.mark.parametrize("after_send", [False, True])
def test_enrollment_change_on_an_open_connection(after_send: bool):
    owner = LabGrantor()
    replacement = Publisher(replace(ROUTE, generation=REVIEWER), os.getuid())
    enrollments = iter([current()] * (2 if after_send else 1) + [replacement])
    with (
        TemporaryDirectory() as tmp,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener,
    ):
        root = Path(tmp)
        directory = root / str(OWNER)
        directory.mkdir(mode=0o700)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        listener.settimeout(3)
        listener.bind(str(directory / "operations.sock"))
        listener.listen()

        def publisher() -> None:
            with listener.accept()[0] as peer:
                if after_send:
                    serve(peer, lambda _: current(), resolve, owner)
                else:
                    peer.settimeout(3)
                    assert not peer.recv(1)

        with ThreadPoolExecutor(1) as pool:
            job = pool.submit(publisher)
            with pytest.raises(Indeterminate if after_send else Refused):
                exchange(lambda: next(enrollments), PACKET, root=root, administrator=os.getuid())
            job.result()
        assert len(owner.calls) == int(after_send)


def test_publisher_must_recheck_generation_on_every_request():
    owner = LabGrantor()
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with left, right:
        left.settimeout(2)
        right.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        left.sendall(encode(PACKET))
        serve(
            right,
            lambda _: Publisher(replace(ROUTE, generation=REVIEWER), os.getuid()),
            resolve,
            owner,
        )
        assert decode(left.recv(512)) == {"version": 1, "error": "refused"}
        assert not owner.calls
