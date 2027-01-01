"""One-shot owner approval clients, typed review and trusted login routing."""

import json
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import cast
from unittest.mock import patch
from uuid import UUID

import pytest
from domain_approvals import Request, canonical, transport
from domain_approvals.client import Denied, Message, decode, query
from domain_cli import main

REQ = Request(
    UUID(int=1),
    UUID(int=2),
    UUID(int=3),
    "allocate",
    50,
    100,
    (("auto", False), ("seconds", 12)),
    "Untrusted description",
)
RID = str(REQ.identifier)
ACTOR = str(UUID(int=4))
GROUP = str(UUID(int=5))
PENDING = {"version": 1, "pending": [RID]}


def packet(data: object) -> bytes:
    return canonical(data).encode("ascii")


@pytest.mark.parametrize(
    "args",
    [
        ("list", RID, None, None),
        ("show", None, None, None),
        ("show", "invalid", None, None),
        ("approve", RID, "x" * 64, 88),
        ("approve", RID, REQ.fingerprint, True),
        ("deny", RID, REQ.fingerprint, 0),
        ("show", RID, REQ.fingerprint, 70),
        ("other", None, None, None),
        ("deny", RID, REQ.fingerprint, 2**63),
    ],
)
def test_invalid_review_command(args: tuple[str, str | None, str | None, int | None]):
    with pytest.raises(ValueError):
        query(*args)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b" " * 4097,
        b'{"version":1,"version":1,"pending":[]}',
        b'{"version":true,"pending":[]}',
        b'{"version":1,"error":"refused","private":"never disclose"}',
        packet({"version": 1, "pending": [RID, RID]}),
        packet({"version": 1, "pending": {}}),
        packet({"version": 1, "pending": [str(UUID(int=n)) for n in range(1, 66)]}),
        packet({"version": 1, "pending": [str(UUID(int=0))]}),
        b"\xff",
        b"null",
    ],
)
def test_invalid_pending_list_has_only_fixed_error(raw: bytes):
    with pytest.raises(ValueError, match=r"^Invalid owner response$"):
        decode(query("list"), raw)


def test_rebuild_inspection_and_reject_duplicate_or_changed_terms():
    raw = packet(REQ.inspection())
    sent = query("show", RID)
    assert decode(sent, raw) == REQ.inspection()
    for altered in (
        raw.replace(b'"seconds":12', b'"seconds":12,"seconds":12'),
        raw.replace(b'"seconds":12', b'"seconds":25'),
        raw.replace(b'"auto":false', b'"auto":0'),
        raw.replace(b"Untrusted description", b"Approved"),
        raw.replace(b"requester_supplied", b"owner_supplied"),
        raw.replace(b'"created":50', b'"created":true'),
        packet({**REQ.inspection(), "unexpected": 1}),
    ):
        with pytest.raises(ValueError):
            decode(sent, altered)
    with pytest.raises(ValueError):
        decode(query("show", ACTOR), raw)


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_reply_matches_reviewed_decision_and_individual(action: str):
    sent = query(action, RID, REQ.fingerprint, 75, individual=ACTOR)
    outcome = "approved" if action == "approve" else "denied"
    reply: Message = {
        "version": 1,
        "id": RID,
        "individual": ACTOR,
        "group": GROUP,
        "until": 75,
        "outcome": outcome,
    }
    assert decode(sent, packet(reply)) == reply
    for change in (
        {"id": ACTOR},
        {"group": ACTOR},
        {"individual": RID},
        {"until": 76},
        {"outcome": "pending"},
        {"extra": True},
    ):
        with pytest.raises(ValueError):
            decode(sent, packet({**reply, **change}))
    with pytest.raises(Denied):
        decode(sent, packet({"version": 1, "error": "refused"}))


def test_real_packet_route_and_read_only_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / "test.sock"
    monkeypatch.setattr(transport, "SYSTEM", tmp_path)
    sent = query("list", individual=ACTOR)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
        server.bind(str(path))
        server.listen(1)
        server.settimeout(3)

        def respond() -> bytes:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(3)
                message = conn.recv(1024)
                conn.sendall(packet(PENDING))
                return message

        with (
            patch.object(os, "statvfs", return_value=SimpleNamespace(f_flag=0)),
            pytest.raises(ValueError),
        ):
            transport.exchange(tmp_path, "test", sent)
        with (
            patch.object(os, "statvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)),
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            received = pool.submit(respond)
            assert transport.exchange(tmp_path, "test", sent) == PENDING
            assert received.result(timeout=4) == packet(sent)


def test_local_owner_directory_must_be_protected(tmp_path: Path):
    sent = query("list")
    tmp_path.chmod(0o777)
    with pytest.raises(ValueError):
        transport.exchange(tmp_path, "test", sent)
    tmp_path.chmod(0o700)
    with (
        patch.object(Path, "lstat", return_value=SimpleNamespace(st_uid=77, st_mode=0o40700)),
        pytest.raises(ValueError),
    ):
        transport.exchange(tmp_path, "test", sent)


def test_no_retry_or_caller_controlled_identity(capsys: pytest.CaptureFixture[str]):
    args = ["approvals", "list", "--resource", "owner"]
    with patch.object(transport, "exchange", return_value=PENDING) as exchange:
        main(args)
        exchange.assert_called_once_with(transport.LOCAL, "owner", query("list"))
        assert json.loads(capsys.readouterr().out) == PENDING
        exchange.reset_mock()
        main(args, reviewer=lambda: ACTOR)
        exchange.assert_called_once_with(
            transport.SYSTEM, "owner", query("list", individual=ACTOR)
        )
        assert json.loads(capsys.readouterr().out) == PENDING
        exchange.reset_mock()
        for invalid in (["--identity", GROUP], ["--until", "90"], ["--resource", "second"]):
            with pytest.raises(SystemExit):
                main(args + invalid, reviewer=lambda: ACTOR)
            assert json.loads(capsys.readouterr().err)["error"] == "invalid_request"
        with pytest.raises(SystemExit):
            main(args, reviewer=lambda: "")
        assert json.loads(capsys.readouterr().err)["error"] == "identity_unavailable"
        exchange.assert_not_called()
    for error, code in (
        (Denied(), "owner_refused"),
        (TimeoutError("private"), "owner_unavailable"),
    ):
        with (
            patch.object(transport, "exchange", side_effect=error) as send,
            pytest.raises(SystemExit),
        ):
            main(
                [
                    "approvals",
                    "approve",
                    "--resource",
                    "owner",
                    "--id",
                    RID,
                    "--until",
                    "88",
                    "--fingerprint",
                    REQ.fingerprint,
                ]
            )
        send.assert_called_once()
        result = capsys.readouterr()
        assert not result.out and cast(dict[str, object], json.loads(result.err)) == {
            "version": 1,
            "error": code,
        }


@pytest.mark.parametrize("resource", ["", ".", "/foreign", "other/owner", "../test", "a" * 49])
def test_shared_exchange_refuses_unscoped_owner_names(tmp_path: Path, resource: str):
    with patch.object(Path, "lstat", side_effect=AssertionError), pytest.raises(ValueError):
        transport.exchange(tmp_path, resource, query("list"))
