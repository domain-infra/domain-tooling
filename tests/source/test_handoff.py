"""Private notification wire format, provider idempotency and restart safety."""

import http.client
import socket
import sqlite3
import ssl
import subprocess
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from threading import Event
from uuid import UUID, uuid4

import pytest
from domain_config import Invalid
from domain_config.statements import canonical, unpack
from domain_notifications.delivery import Notice
from domain_notifications.event import Channel, Kind, Severity
from domain_notifications.handoff import PATH, Dispatch, Reference
from domain_notifications.receipts import LEASE, Effect, Outcome, Receipts, initialize
from domain_notifications.transport import Endpoint, Identity

NOTICE = Notice(
    UUID(int=1), UUID(int=2), UUID(int=3), Kind.DECISION_REQUESTED, Severity.WARNING, 200
)
PHONE = Dispatch(NOTICE, Channel.NTFY, UUID(int=4), 100)
WAKE = Dispatch(NOTICE, Channel.WAKE, UUID(int=5), 100, Reference(UUID(int=6), UUID(int=7)))
PEER = replace(PHONE, notice=replace(NOTICE, route=uuid4()), binding=uuid4())


@contextmanager
def admit(request: Dispatch) -> Generator[None]:
    assert request in (PHONE, PEER, WAKE)
    yield


def unexpected(request: Dispatch) -> Outcome:
    pytest.fail("Unexpected effect")


def accepted(request: Dispatch) -> Outcome:
    return Outcome.ACCEPTED


@pytest.fixture
def store(tmp_path: Path) -> Receipts:
    path = tmp_path / "acceptance.db"
    initialize(path)
    return Receipts(path, Channel.NTFY, lambda: 101)


def attempt(
    store: Receipts, item: Dispatch = PHONE, apply: Effect = unexpected, probe: Effect = unexpected
) -> bytes | None:
    return store.accept(item.encode(), admit=admit, apply=apply, reconcile=probe)


def test_minimal_typed_handoff():
    for request in PHONE, WAKE:
        assert Dispatch.decode(request.encode()) == request
        assert str(request.binding) not in repr(request)
        assert str(request.binding).encode() not in request.accepted()
    assert "reference" not in unpack(PHONE.encode())
    assert PHONE.accepted() != WAKE.accepted() != PEER.accepted()
    with pytest.raises(Invalid):
        replace(PHONE, reference=WAKE.reference)
    with pytest.raises(Invalid):
        replace(WAKE, reference=None)


@pytest.mark.parametrize(
    "change",
    [
        {"version": True},
        {"created": True},
        {"created": 200},
        {"expires": 1000000},
        {"kind": "custom"},
        {"url": "https://untrusted.invalid"},
        {"topic": "custom"},
        {"thread": str(uuid4())},
        {"recipient": None},
        {"binding": str(UUID(int=0))},
        {"provider": "email"},
        {"reference": {"issuer": str(uuid4())}},
        {"route": NOTICE.route.hex},
    ],
)
def test_unknown_fields_and_substitutions(change: dict[str, object]):
    for item in PHONE, WAKE:
        with pytest.raises(Invalid):
            Dispatch.decode(canonical(unpack(item.encode()) | change))


@pytest.mark.parametrize(
    "body", [b"", b"{}" * 1025, b"{}", b'{"a":1,"a":1}', b" " + PHONE.encode()]
)
def test_ambiguous_encoding(body: bytes):
    with pytest.raises(Invalid):
        Dispatch.decode(body)


def test_lost_receipt_is_exact_and_rechecks_authority(store: Receipts):
    assert attempt(store, apply=accepted) == PHONE.accepted()
    reopened = replace(store, now=lambda: 102)
    assert attempt(reopened) == PHONE.accepted()
    with pytest.raises(Invalid):
        attempt(reopened, PEER)
    with pytest.raises(Invalid):
        attempt(reopened, WAKE)
    with pytest.raises(AssertionError):
        attempt(reopened, replace(PHONE, binding=uuid4()))
    with pytest.raises(Invalid):
        attempt(replace(store, provider=Channel.WAKE), WAKE)
    with pytest.raises(Invalid):
        attempt(store)
    with pytest.raises(Invalid):
        attempt(replace(store, now=lambda: 200))
    assert str(PHONE.binding).encode() not in store.path.read_bytes()


def test_interrupted_remote_effect_can_only_be_reconciled(store: Receipts):
    sent: list[UUID] = []

    def lost(item: Dispatch) -> Outcome:
        sent.append(item.notice.identifier)
        raise TimeoutError

    with pytest.raises(TimeoutError):
        attempt(store, apply=lost)
    with pytest.raises(Invalid):
        attempt(store, PEER)
    assert attempt(store, probe=lambda _: Outcome.UNKNOWN) is None
    assert attempt(store, probe=accepted) == PHONE.accepted()
    assert attempt(store) == PHONE.accepted()
    assert sent == [NOTICE.identifier]


def test_verified_human_fallback_only_after_definite_absence(store: Receipts):
    assert attempt(store, apply=lambda _: Outcome.ABSENT) is None
    assert attempt(store, PEER, accepted) == PEER.accepted()
    with pytest.raises(Invalid):
        attempt(store)


def test_no_agent_substitution_even_after_failure(store: Receipts):
    sink = replace(store, provider=Channel.WAKE)
    assert attempt(sink, WAKE, lambda _: Outcome.ABSENT) is None
    for other in (
        replace(WAKE, binding=uuid4()),
        replace(WAKE, notice=replace(NOTICE, recipient=uuid4())),
        replace(WAKE, reference=Reference(uuid4(), uuid4())),
        replace(WAKE, notice=replace(NOTICE, kind=Kind.HEALTHY)),
        replace(WAKE, notice=replace(NOTICE, expires=201)),
    ):
        with pytest.raises(Invalid):
            sink.accept(other.encode(), admit=allow, apply=unexpected, reconcile=unexpected)


@contextmanager
def allow(request: Dispatch) -> Generator[None]:
    yield


def test_stalled_worker_never_holds_the_database_or_overwrites_recovery(store: Receipts):
    running, release = Event(), Event()
    other = replace(PEER, notice=replace(PEER.notice, identifier=uuid4(), recipient=uuid4()))

    def pause(item: Dispatch) -> Outcome:
        running.set()
        assert release.wait(10)
        return Outcome.ABSENT

    with ThreadPoolExecutor(max_workers=1) as executor:
        first = executor.submit(attempt, store, PHONE, pause)
        try:
            assert running.wait(5)
            with pytest.raises(Invalid):
                attempt(store)
            assert (
                store.accept(other.encode(), admit=allow, apply=accepted, reconcile=unexpected)
                == other.accepted()
            )
            recovered = replace(store, now=lambda: 101 + LEASE)
            assert attempt(recovered, probe=accepted) == PHONE.accepted()
        finally:
            release.set()
        with pytest.raises(Invalid):
            first.result()
    assert attempt(recovered) == PHONE.accepted()


def test_expired_receipts_are_collected_without_rollback_replay(store: Receipts):
    assert attempt(store, apply=accepted)
    later = replace(store, now=lambda: 201)
    fresh = replace(PHONE, created=200, notice=replace(NOTICE, identifier=uuid4(), expires=300))
    assert later.accept(fresh.encode(), admit=allow, apply=accepted, reconcile=unexpected)
    with sqlite3.connect(store.path) as db:
        assert db.execute("SELECT delivery FROM receipts").fetchall() == [
            (str(fresh.notice.identifier),)
        ]
    db.close()
    with pytest.raises(Invalid):
        attempt(store)


@pytest.fixture
def peers(tmp_path: Path) -> tuple[Identity, Identity, Identity]:
    def pair(name: str) -> tuple[Path, Path]:
        key, cert = tmp_path / (name + ".key"), tmp_path / (name + ".pem")
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ed25519",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=" + name,
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-keyout",
                key,
                "-out",
                cert,
            ],
            check=True,
            capture_output=True,
            timeout=5,
        )
        return cert, key

    a, b, c = pair("sender"), pair("receiver"), pair("other")
    return Identity(*a, b[0]), Identity(*b, a[0]), Identity(*c, b[0])


@contextmanager
def exchange(
    sender: Identity, receiver: Identity, ledger: Receipts, mode: str, packet: Dispatch = PHONE
) -> Generator[Endpoint]:
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(4)
        listener.listen()
        context = receiver.context(server=True)

        def receive() -> None:
            raw, _ = listener.accept()
            raw.settimeout(4)
            try:
                with (
                    raw,
                    context.wrap_socket(raw, server_side=True) as stream,
                    stream.makefile("rb") as incoming,
                ):
                    receiver.require_peer(stream)
                    assert incoming.readline() == f"POST {PATH} HTTP/1.1\r\n".encode()
                    headers = http.client.parse_headers(incoming)
                    assert headers["Content-Type"] == "application/json"
                    size = int(headers["Content-Length"])
                    assert size == len(packet.encode())
                    body = incoming.read(size)
                    receipt = ledger.accept(
                        body,
                        admit=admit,
                        apply=unexpected if mode == "retry" else accepted,
                        reconcile=unexpected,
                    )
                    assert receipt
                    if mode == "lost":
                        return
                    if mode == "wrong":
                        receipt = WAKE.accepted()
                    status = (
                        b"307 Temporary Redirect\r\nLocation: https://unregistered.invalid/"
                        if mode == "redirect"
                        else b"200 OK"
                    )
                    stream.sendall(
                        b"HTTP/1.1 "
                        + status
                        + b"\r\nContent-Type: application/json\r\nContent-Length: "
                        + str(len(receipt)).encode()
                        + b"\r\n\r\n"
                        + receipt
                    )
            except ssl.SSLError:
                if mode != "untrusted":
                    raise

        remote = pool.submit(receive)
        try:
            yield Endpoint(
                packet.provider, "127.0.0.1", listener.getsockname()[1], sender, lambda: 101
            )
        finally:
            remote.result()


@pytest.mark.parametrize(("packet", "seconds"), [(WAKE, 7), (PHONE, 2)])
def test_only_an_authenticated_wake_receipt_gets_the_longer_read(
    peers: tuple[Identity, Identity, Identity],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    packet: Dispatch,
    seconds: int,
):
    sender, receiver, _ = peers
    ledger = Receipts(tmp_path / "provider.db", packet.provider, lambda: 101)
    initialize(ledger.path)
    response = http.client.HTTPSConnection.getresponse

    def observe(connection: http.client.HTTPSConnection) -> http.client.HTTPResponse:
        assert connection.timeout == 2
        assert isinstance(connection.sock, ssl.SSLSocket)
        sender.require_peer(connection.sock)
        assert connection.sock.gettimeout() == seconds
        return response(connection)

    monkeypatch.setattr(http.client.HTTPSConnection, "getresponse", observe)
    with exchange(sender, receiver, ledger, "accepted", packet) as endpoint:
        assert endpoint.post(packet) == packet.notice.identifier


def test_lost_tls_reply_recovers_without_repeating_effect(
    peers: tuple[Identity, Identity, Identity], tmp_path: Path
):
    sender, receiver, other = peers
    ledger = Receipts(tmp_path / "provider.db", Channel.NTFY, lambda: 101)
    initialize(ledger.path)
    for client, mode in (
        (other, "untrusted"),
        (sender, "lost"),
        (sender, "retry"),
        (sender, "wrong"),
        (sender, "redirect"),
    ):
        with exchange(client, receiver, ledger, mode) as endpoint:
            if mode == "retry":
                assert endpoint.post(PHONE) == PHONE.notice.identifier
            elif mode == "untrusted":
                with pytest.raises((OSError, http.client.HTTPException)):
                    endpoint.post(PHONE)
            elif mode == "lost":
                with pytest.raises(http.client.RemoteDisconnected):
                    endpoint.post(PHONE)
            else:
                with pytest.raises(Invalid):
                    endpoint.post(PHONE)
    with exchange(sender, other, ledger, "untrusted") as endpoint, pytest.raises(ssl.SSLError):
        endpoint.post(PHONE)


def test_receiver_rejects_noncanonical_posts(peers: tuple[Identity, Identity, Identity]):
    from domain_notifications.receiver import receive

    client, server, _ = peers
    delivered: list[bytes] = []

    def accept(body: bytes) -> bytes:
        delivered.append(body)
        return PHONE.accepted()

    def post(frame: bytes) -> int:
        local, remote = socket.socketpair()
        local.settimeout(3)
        with local, remote, ThreadPoolExecutor(max_workers=1) as pool:
            task = pool.submit(receive, remote, server, "127.0.0.1:8443", accept)
            with client.context(server=False).wrap_socket(
                local, server_hostname="127.0.0.1"
            ) as conn:
                client.require_peer(conn)
                conn.sendall(frame)
                with http.client.HTTPResponse(conn) as reply:
                    reply.begin()
                    reply.read()
                    status = reply.status
            task.result()
            return status

    content = PHONE.encode()
    wire = (
        f"POST {PATH} HTTP/1.1\r\nHost: 127.0.0.1:8443\r\nConnection: close\r\n"
        f"Content-Type: application/json\r\nContent-Length: {len(content)}\r\n\r\n"
    ).encode() + content
    for before, after in (
        (b"POST", b"GET"),
        (b"/v1/", b"/other/"),
        (b"8443", b"8444"),
        (b"Content-Type:", b"Transfer-Encoding: chunked\r\nContent-Type:"),
        (b"Content-Length:", b"content-length: 1\r\nContent-Length:"),
        (b"application/json", b"text/plain"),
        (b"Content-Length: ", b"Content-Length: 9"),
    ):
        assert post(wire.replace(before, after, 1)) == 400
    assert delivered == []
    assert post(wire) == 200
    assert delivered == [content]
