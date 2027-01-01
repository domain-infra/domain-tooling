"""Check the actual packet and service-role boundary with synthetic private accounts."""

import json
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

import pytest
from domain_approvals import Group
from domain_approvals.client import inspection, query
from domain_approvals.eligibility import Scope
from domain_delegation import Caller, Indeterminate, decode, encode
from domain_delegation.coverage import check_coverage
from domain_delegation.enrollment import Enrollment, assignments
from domain_delegation.ledger import initialize
from domain_delegation.owner import Channels, Endpoint, User
from domain_delegation.publisher import Service
from domain_delegation.relay import Relay
from domain_delegation.roster import Duties, Roster
from domain_delegation.schema import Message, Refused, mapping
from domain_delegation.transport import Publisher

from tools.installed_fulfillment import (
    ACTOR,
    CALLER,
    COLLECTOR,
    CONSUMER,
    OWNER,
    REVIEWER,
    TEAM,
    Participant,
    owner_contract,
)

UID = os.geteuid()
CHANNELS = Channels(CALLER.route, UID + 1, UID + 2, ((UID + 3, COLLECTOR),))
REFUSAL: Message = {"version": 1, "error": "refused"}
DUTIES = Duties(CALLER.route, frozenset({ACTOR}), frozenset({TEAM}))


def test_installed_contract(tmp_path: Path):
    tmp_path.chmod(0o700)
    owner_contract(tmp_path)


@pytest.fixture
def endpoint(tmp_path: Path) -> Endpoint:
    tmp_path.chmod(0o700)
    path = tmp_path / "operations.sqlite"
    initialize(path, OWNER)
    grantor = Participant().grantor(path)

    def resolve(uid: int) -> User:
        if uid != UID:
            raise Refused
        return User(REVIEWER, True)

    def refuse(*_: object) -> Message:
        raise AssertionError("Unauthorized dispatch")

    return Endpoint(CHANNELS, grantor, lambda: CHANNELS, resolve, refuse, refuse)


def invoke(endpoint: Endpoint, raw: bytes) -> Message:
    client, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with client, peer:
        client.settimeout(2)
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        client.sendall(raw)
        endpoint.serve(peer)
        return decode(client.recv(16385))


@pytest.mark.parametrize("uid", [0, 65534, -1, True, 2**32 - 1, UID + 2, UID + 3])
def test_ambiguous_or_invalid_uid(uid: int):
    with pytest.raises(ValueError):
        replace(CHANNELS, publisher=uid)


@pytest.mark.parametrize(
    "packet",
    [
        CALLER.query(),
        query("list", individual=str(ACTOR)),
        {"command": "check-reviewers"},
        {
            "command": "admin",
            "action": "run",
            "resource": CALLER.route.resource,
            "identity": str(ACTOR),
        },
        {"command": "admin", "action": "run", "resource": "other", "identity": str(REVIEWER)},
        {"command": "exec", "action": "restart", "identity": str(REVIEWER)},
    ],
)
def test_user_cannot_claim_other_roles(endpoint: Endpoint, packet: Message):
    assert invoke(endpoint, encode(packet)) == REFUSAL


def test_protocol_and_identity(endpoint: Endpoint):
    for payload in (b'{"version":1,"version":1,"review":"list"}', b"x" * 4097, b"null"):
        assert invoke(endpoint, payload) == REFUSAL
    assert invoke(endpoint, encode(query("list"))) == {"version": 1, "pending": []}

    def human(_uid: int) -> User:
        return User(REVIEWER, False)

    user = replace(endpoint, resolve=human)
    assert invoke(user, encode(query("list"))) == REFUSAL
    assert (
        invoke(
            replace(endpoint, current=lambda: replace(CHANNELS, publisher=9000)),
            encode(query("list")),
        )
        == REFUSAL
    )


@pytest.mark.parametrize("role", ["system", "publisher", "portal"])
def test_service_credentials_are_disjoint(endpoint: Endpoint, role: str):
    selected = (
        replace(CHANNELS, collectors=((UID, COLLECTOR),))
        if role == "portal"
        else replace(CHANNELS, **{role: UID})
    )
    channel = replace(endpoint, channels=selected, current=lambda: selected)
    assert invoke(channel, encode(query("list"))) == REFUSAL
    packets: list[Message] = [
        query("list", individual=str(ACTOR)),
        CALLER.query(),
        {"version": 1, "command": "check-reviewers"},
    ]
    for data in packets:
        if (
            (role == "portal" and "review" in data)
            or (role == "publisher" and "target" in data)
            or (role == "system" and "command" in data)
        ):
            continue
        assert invoke(channel, encode(data)) == REFUSAL


def test_exact_actor_and_unknown_result(endpoint: Endpoint):
    packet: Message = {
        "version": 1,
        "operation": "verify",
        "id": str(uuid4()),
        "command": "admin",
        "action": "run",
        "resource": CALLER.route.resource,
        "identity": str(REVIEWER),
    }
    operate = Mock(return_value=packet | {"result": True})
    enabled = replace(endpoint, operate=operate)
    assert invoke(enabled, json.dumps(packet).encode()) == packet | {"result": True}
    operate.assert_called_once_with(Caller(CALLER.route, REVIEWER), packet)
    operate.side_effect = ValueError
    with pytest.raises(Indeterminate):
        invoke(enabled, encode(packet))
    assert operate.call_count == 2
    for extra in ({"version": True}, {"operation": "run x"}, {"id": "bad"}, {"task": "exec"}):
        invalid: Message = {**packet, **extra}
        assert invoke(enabled, encode(invalid)) == REFUSAL
    assert operate.call_count == 2


def projection(grouped: frozenset[UUID]) -> Message:
    members = frozenset({Group(TEAM, grouped)})
    people = grouped | {ACTOR}
    roster = Roster(
        DUTIES,
        frozenset((person, 1000 + person.int) for person in people),
        members,
        people,
        proposed=True,
    )
    return {
        "version": 1,
        "command": "check-reviewers",
        "projection": json.loads(roster.encode(uuid4().bytes)),
    }


@pytest.mark.parametrize("remaining", [ACTOR, CONSUMER, REVIEWER])
def test_project_pending_coverage(endpoint: Endpoint, remaining: UUID):
    packet = projection(frozenset({remaining}))
    grantor = endpoint.grantor
    inv = Participant().invocation()

    def covered() -> object:
        return check_coverage(grantor, DUTIES, packet, lambda _who, _uid: True)["covered"]

    assert covered() is True
    grantor.request(inv)
    assert covered() is (remaining == REVIEWER)
    assert check_coverage(grantor, DUTIES, packet, lambda _who, _uid: False)["covered"] is False
    assert grantor.status(inv.ticket)["state"] == "pending"
    grantor.cancel(inv.ticket)
    assert covered() is True


def test_coverage_requires_complete_duties(endpoint: Endpoint):
    packet: Message = projection(frozenset({REVIEWER}))
    modifications: tuple[Message, ...] = (
        {"kind": "current"},
        {"challenge": "00" * 16},
        {"route": {}},
        {"individuals": []},
    )
    for changes in modifications:
        altered = packet | {"projection": mapping(packet["projection"]) | changes}
        with pytest.raises(ValueError):
            check_coverage(endpoint.grantor, DUTIES, altered, lambda _who, _uid: True)
    nonce = uuid4().bytes
    packet = {
        "command": "check-coverage",
        "version": 1,
        "target": CALLER.route.target,
        "resource": CALLER.route.resource,
        "projection": json.loads(Scope(OWNER, TEAM).encode(nonce, {REVIEWER: 1010})),
    }
    with pytest.raises(ValueError):
        check_coverage(endpoint.grantor, DUTIES, packet, lambda _who, _uid: True)
    duties = replace(DUTIES, individuals=frozenset())
    assert check_coverage(endpoint.grantor, duties, packet, lambda _who, _uid: True) == {
        "version": 1,
        "challenge": nonce.hex(),
        "group": str(TEAM),
        "owner": str(OWNER),
        "covered": True,
    }


@pytest.mark.parametrize("failure", ["lost", "replaced", "valid"])
def test_enrolled_relay(endpoint: Endpoint, tmp_path: Path, failure: str):
    entry = Publisher(CALLER.route, UID)
    directory = tmp_path / "authorities"
    directory.mkdir(mode=0o755)
    enrollment = Enrollment(directory, UID)
    enrollment.record.write_bytes(assignments((entry,)))
    enrollment.record.chmod(0o644)
    relay = Relay(Service(OWNER, CALLER.route.generation, enrollment), tmp_path)
    role = replace(CHANNELS, publisher=UID)

    def change_generation() -> None:
        replacement = tmp_path / "updated"
        replacement.write_bytes(
            assignments((replace(entry, route=replace(entry.route, generation=uuid4())),))
        )
        replacement.chmod(0o644)
        replacement.replace(enrollment.record)

    def current() -> Channels:
        # The owner asks for current roles only after authenticating the received packet.
        if failure == "replaced":
            change_generation()
        return role

    owner = replace(endpoint, channels=role, current=current)
    inv = Participant().invocation()
    with (
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener,
        ThreadPoolExecutor(1) as pool,
    ):
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        listener.settimeout(3)
        listener.bind(str(tmp_path / (CALLER.route.resource + ".sock")))
        listener.listen()
        with pytest.raises(ValueError):
            relay.describe(CALLER)

        def serve() -> None:
            with listener.accept()[0] as peer:
                if failure == "lost":
                    assert peer.recv(4096)
                    owner.grantor.request(inv)
                    return
                owner.serve(peer)

        with patch("domain_delegation.relay.os.statvfs", return_value=Mock(f_flag=os.ST_RDONLY)):
            job = pool.submit(serve)
            if failure == "valid":
                assert relay.request(inv)["state"] == "pending"
            else:
                with pytest.raises(Indeterminate):
                    relay.request(inv)
            job.result()
            assert owner.grantor.status(inv.ticket)["state"] == "pending"
            change_generation()
            with pytest.raises(Refused):
                relay.request(inv)
        listener.setblocking(False)
        with pytest.raises(BlockingIOError):
            listener.accept()


def system_peer(endpoint: Endpoint) -> Endpoint:
    def agent(who: UUID) -> User:
        return User(who, True)

    channels = replace(endpoint.channels, system=UID)
    return replace(endpoint, channels=channels, current=lambda: channels, lookup=agent)


def inbox(who: UUID = REVIEWER) -> Message:
    return {
        "version": 2,
        "owner": str(OWNER),
        "target": CALLER.route.target,
        "resource": CALLER.route.resource,
        "individual": str(who),
        "challenge": str(uuid4()),
    }


def notice(system: Endpoint, who: UUID = REVIEWER) -> Message | None:
    header = inbox(who)
    result = invoke(system, encode(header | {"command": "agent-notice"}))
    pending = result.pop("pending")
    assert result == header
    return None if pending is None else mapping(pending)


@pytest.mark.parametrize(
    "change",
    [
        {"version": True},
        {"version": 1},
        {"version": 2.0},
        {"target": "other"},
        {"owner": str(uuid4())},
        {"resource": "other"},
        {"individual": str(COLLECTOR)},
        {"individual": str(OWNER)},
        {"individual": None},
        {"challenge": str(UUID(int=0))},
        {"challenge": "bad"},
        {"id": str(uuid4())},
        {"identity": str(ACTOR)},
        {"review": "list"},
    ],
)
def test_inbox_rejects_substitution_before_account_lookup(endpoint: Endpoint, change: Message):
    lookup = Mock(side_effect=AssertionError)
    system = replace(system_peer(endpoint), lookup=lookup)
    assert invoke(system, encode(inbox() | {"command": "agent-notice"} | change)) == REFUSAL
    lookup.assert_not_called()


def test_only_the_system_may_poll_an_enrolled_agent(endpoint: Endpoint):
    packet = encode(inbox() | {"command": "agent-notice"})
    for channels in (
        CHANNELS,
        replace(CHANNELS, publisher=UID),
        replace(CHANNELS, collectors=((UID, COLLECTOR),)),
    ):
        peer = replace(endpoint, channels=channels, current=Mock(return_value=channels))
        assert invoke(peer, packet) == REFUSAL
    system = system_peer(endpoint)
    assert invoke(replace(system, lookup=None), packet) == REFUSAL
    assert (
        invoke(replace(system, lookup=Mock(return_value=User(REVIEWER, False))), packet) == REFUSAL
    )
    assert (
        invoke(replace(system, lookup=Mock(return_value=User(uuid4(), True))), packet) == REFUSAL
    )
    assert notice(replace(system, lookup=Mock(return_value=None))) is None
    with pytest.raises(ConnectionError):
        notice(replace(system, lookup=Mock(side_effect=ConnectionError)))


@pytest.mark.parametrize(
    "change", ["offline", "membership", "outage", "cancel", "expire", "policy"]
)
def test_qualified_agent_inbox_matches_current_review_rights(endpoint: Endpoint, change: str):
    agent = uuid4()
    resource = Participant()
    resource.named = frozenset({REVIEWER})
    resource.additional = (Group(uuid4(), frozenset({REVIEWER, agent})),)
    grantor = resource.grantor(endpoint.grantor.path)
    inv = resource.invocation()
    assert grantor.request(inv)["state"] == "pending"
    system = system_peer(replace(endpoint, grantor=grantor))
    assert notice(system, ACTOR) is None and notice(system, CONSUMER) is None
    assert notice(system, uuid4()) is None
    expected: Message = {"id": str(inv.ticket.identifier), "created": 100, "expires": 160}
    assert notice(system, agent) == notice(system) == expected
    second = replace(endpoint, grantor=grantor, resolve=Mock(return_value=User(agent, True)))
    assert invoke(second, encode(query("list")))["pending"] == [expected["id"]]
    if change == "offline":
        resource.offline = frozenset({agent})
    elif change == "membership":
        resource.additional = ()
    elif change == "outage":
        resource.reachable = False
        with pytest.raises(ConnectionError):
            notice(system, agent)
        assert invoke(second, encode(query("list")))["pending"] == []
        resource.reachable = True
        assert notice(system, agent) == expected
        return
    elif change == "cancel":
        grantor.cancel(inv.ticket)
    elif change == "expire":
        resource.now = 160
    else:
        resource.revision = uuid4()
    assert notice(system, agent) is None
    assert invoke(second, encode(query("list")))["pending"] == []
    assert invoke(second, encode(query("show", str(inv.ticket.identifier)))) == REFUSAL
    assert notice(system) == (expected if change in {"offline", "membership"} else None)
    assert not resource.attempts


def test_endpoint_cannot_review_another_generation(endpoint: Endpoint):
    resource = Participant()
    grantor = resource.grantor(endpoint.grantor.path)
    inv = resource.invocation()
    grantor.request(inv)
    current = replace(endpoint, grantor=grantor)
    roles = replace(CHANNELS, route=replace(CALLER.route, generation=uuid4()))
    other = replace(current, channels=roles, current=lambda: roles)
    show = query("show", str(inv.ticket.identifier))
    request = inspection(invoke(current, encode(show)))
    assert notice(system_peer(other)) is None
    assert invoke(other, encode(query("list")))["pending"] == []
    assert invoke(other, encode(show)) == REFUSAL
    decision = query("approve", str(inv.ticket.identifier), request.fingerprint, 120)
    assert invoke(other, encode(decision)) == REFUSAL
    assert notice(system_peer(current)) is not None
    assert grantor.status(inv.ticket)["state"] == "pending"


def test_independent_agents_race_one_decision_from_current_inboxes(endpoint: Endpoint):
    other = uuid4()
    resource = Participant()
    resource.members |= {other}
    grantor = resource.grantor(endpoint.grantor.path)
    inv = resource.invocation()
    grantor.request(inv)
    first = replace(endpoint, grantor=grantor)
    second = replace(first, resolve=Mock(return_value=User(other, True)))
    system = system_peer(first)
    assert notice(system) == notice(system, other) is not None
    show = encode(query("show", str(inv.ticket.identifier)))
    request = inspection(invoke(first, show))
    assert inspection(invoke(second, show)).fingerprint == request.fingerprint

    def decide(peer: Endpoint, action: str) -> Message:
        command = query(action, str(inv.ticket.identifier), request.fingerprint, 120)
        return invoke(peer, encode(command))

    with ThreadPoolExecutor(2) as pool:
        replies = list(pool.map(decide, (first, second), ("approve", "deny")))
    assert replies.count(REFUSAL) == 1
    assert notice(system) is None and notice(system, other) is None
    approved = replies[0] != REFUSAL
    assert grantor.fulfill(inv.ticket)["state"] == ("active" if approved else "denied")
    assert resource.attempts == ([inv] if approved else [])


def test_agent_only_proposal_checks_pending_independence_and_preserves_human_coverage(
    endpoint: Endpoint,
):
    packet = projection(frozenset({REVIEWER, CONSUMER}))
    grantor = endpoint.grantor
    duty = mapping(packet["projection"])

    def covered(*agents: UUID, direct: bool = True) -> bool:
        change = packet | {"projection": duty | {"agents": sorted(map(str, agents))}}
        return (
            check_coverage(grantor, DUTIES, change, lambda _who, _uid: True, agents_only=direct)[
                "covered"
            ]
            is True
        )

    assert covered(ACTOR)
    assert not covered()
    assert covered(direct=False)
    inv = Participant().invocation()
    grantor.request(inv)
    assert not covered(ACTOR, CONSUMER)
    assert covered(REVIEWER)
    assert covered(ACTOR, CONSUMER, direct=False)
    assert grantor.status(inv.ticket)["state"] == "pending"


def test_agent_only_channel_refuses_untyped_membership(endpoint: Endpoint):
    duties = Duties(CALLER.route, frozenset(), frozenset({TEAM}))
    packet: Message = {
        "version": 1,
        "command": "check-coverage",
        "target": CALLER.route.target,
        "resource": CALLER.route.resource,
        "projection": json.loads(Scope(OWNER, TEAM).encode(uuid4().bytes, {REVIEWER: 1200})),
    }
    with pytest.raises(ValueError):
        check_coverage(endpoint.grantor, duties, packet, lambda _who, _uid: True, agents_only=True)
