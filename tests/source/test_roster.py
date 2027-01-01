"""Exercise owner-scoped membership, including changes affecting multiple duties."""

import json
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID, uuid4

import pytest
from domain_approvals import Group
from domain_approvals.eligibility import LIMIT, Scope
from domain_delegation.roster import Duties, Roster

from tools.installed_fulfillment import ACTOR, CALLER, CONSUMER, OWNER, REVIEWER, TEAM, Participant

OTHER, SECOND, OUTSIDE = (UUID(int=n) for n in (41, 42, 43))
FIRST = Group(TEAM, frozenset({ACTOR, CONSUMER, REVIEWER}))
BACKUP = Group(SECOND, frozenset({REVIEWER, OTHER}))
DUTIES = Duties(CALLER.route, frozenset({OTHER}), frozenset({TEAM, SECOND}))
PEOPLE = FIRST.members | BACKUP.members
CURRENT = Roster(
    DUTIES,
    frozenset((who, uid) for uid, who in enumerate(sorted(PEOPLE), 1000)),
    frozenset({FIRST, BACKUP}),
    PEOPLE,
)
NONCE = uuid4().bytes


def test_narrow_without_mixing_owners_or_lending_direct_authority():
    inv = Participant().invocation()
    only_team = Duties(CALLER.route, frozenset(), frozenset({TEAM}))
    isolated = CURRENT.reviewers(inv, only_team).resolve(inv)
    assert not isolated.individuals
    assert isolated.groups == (Group(TEAM, frozenset({REVIEWER})),)
    assert CURRENT.coverage(DUTIES) == PEOPLE
    active = replace(CURRENT, reachable=PEOPLE - {REVIEWER})
    selected = active.reviewers(inv, DUTIES).resolve(inv)
    assert selected.individuals == {OTHER}
    assert selected.groups == (Group(TEAM, frozenset()), Group(SECOND, frozenset({OTHER})))
    with pytest.raises(ValueError):
        CURRENT.reviewers(inv, replace(DUTIES, individuals=frozenset({OUTSIDE})))
    with pytest.raises(ValueError):
        CURRENT.reviewers(inv, replace(DUTIES, groups=frozenset({OUTSIDE})))
    with pytest.raises(ValueError):
        CURRENT.reviewers(inv, replace(DUTIES, route=replace(CALLER.route, generation=uuid4())))
    with pytest.raises(ValueError):
        replace(
            CURRENT, duties=replace(DUTIES, route=replace(CALLER.route, generation=uuid4()))
        ).reviewers(inv, DUTIES)


def test_proposed_coverage_must_include_an_independent_reviewer_for_pending_work():
    inv = Participant().invocation()
    proposal = replace(CURRENT, reachable=frozenset({ACTOR, CONSUMER}), proposed=True)
    assert proposal.coverage(DUTIES) == {ACTOR, CONSUMER}
    assert not proposal.coverage(DUTIES, pending=inv)
    restored = replace(proposal, reachable=PEOPLE)
    assert restored.coverage(DUTIES, pending=inv) == {OTHER, REVIEWER}
    with pytest.raises(ValueError):
        restored.coverage(replace(DUTIES, groups=frozenset({SECOND})), pending=inv)
    with pytest.raises(ValueError):
        restored.reviewers(inv, DUTIES)


def test_simultaneous_loss_of_all_independent_routes():
    named = replace(DUTIES, individuals=frozenset({OTHER, REVIEWER}))
    empty = frozenset(Group(group, frozenset()) for group in named.groups)
    for who in (OTHER, REVIEWER):
        alone = Roster(named, frozenset({(who, 1200)}), empty, frozenset({who}), proposed=True)
        assert alone.coverage(named) == {who}
    joint = Roster(named, frozenset(), empty, frozenset(), proposed=True)
    wire = joint.encode(NONCE)
    check = named.decode(NONCE, wire, proposed=True)
    assert not check.coverage(named)
    with pytest.raises(ValueError):
        named.decode(NONCE, wire)
    with pytest.raises(ValueError):
        check.reviewers(Participant().invocation(), named)
    with pytest.raises(ValueError):
        DUTIES.decode(NONCE, CURRENT.encode(NONCE), proposed=True)


@pytest.mark.parametrize(
    "field", ["owner", "generation", "target", "resource", "groups", "individuals"]
)
def test_response_is_bound_to_the_exact_enrollment(field: str):
    if field in ("groups", "individuals"):
        wrong = replace(DUTIES, **{field: frozenset({OUTSIDE})})
    else:
        value = uuid4() if field in ("owner", "generation") else "alternate"
        wrong = replace(DUTIES, route=replace(CALLER.route, **{field: value}))
    with pytest.raises(ValueError):
        wrong.decode(NONCE, CURRENT.encode(NONCE))


@pytest.mark.parametrize(
    "case", ["nonce", "missing", "extra", "duplicate", "uid", "malformed", "oversize", "truncated"]
)
def test_invalid_observations(case: str):
    wire = CURRENT.encode(NONCE)
    if case == "nonce":
        bad = CURRENT.encode(uuid4().bytes)
    elif case == "missing":
        bad = wire.replace(b'"reachable":', b'"unknown":')
    elif case == "extra":
        bad = wire[:-1] + b',"extra":null}'
    elif case == "duplicate":
        bad = b'{"kind":"current",' + wire[1:]
    elif case == "uid":
        bad = wire.replace(b":1000", b":true")
    elif case == "malformed":
        bad = b'{"users":[]}'
    elif case == "oversize":
        bad = bytes(LIMIT + 1)
    else:
        bad = wire[:-1]
    assert bad != wire
    with pytest.raises(ValueError):
        DUTIES.decode(NONCE, bad)


def test_refuse_ambiguous_or_overbroad_observations():
    with pytest.raises(ValueError):
        replace(CURRENT, users=CURRENT.users | {(OUTSIDE, 1200)})
    with pytest.raises(ValueError):
        replace(CURRENT, users=CURRENT.users | {(ACTOR, 1200)})
    with pytest.raises(ValueError):
        replace(CURRENT, users=frozenset((who, 1234) for who in PEOPLE))
    with pytest.raises(ValueError):
        replace(CURRENT, users=frozenset())
    with pytest.raises(ValueError):
        replace(CURRENT, members=frozenset({FIRST}))
    with pytest.raises(ValueError):
        replace(CURRENT, reachable=PEOPLE | {OUTSIDE})
    with pytest.raises(ValueError):
        replace(DUTIES, individuals=frozenset({TEAM}))
    with pytest.raises(ValueError):
        replace(DUTIES, individuals=frozenset({OWNER}))
    with pytest.raises(ValueError):
        CURRENT.encode(bytes(16))


def test_fixed_scope_local_channel_and_peer():
    with TemporaryDirectory() as folder, socket.socket(socket.AF_UNIX) as server:
        path = Path(folder) / "members"
        server.bind(str(path))
        server.listen()
        server.settimeout(5)

        def respond(single: bool = False) -> bytes:
            with server.accept()[0] as peer:
                peer.settimeout(3)
                nonce = peer.recv(17, socket.MSG_WAITALL)
                if nonce:
                    assert len(nonce) == 16
                    reply = (
                        Scope(OWNER, TEAM).encode(nonce, {REVIEWER: 1200})
                        if single
                        else CURRENT.encode(nonce)
                    )
                    peer.sendall(reply)
                return nonce

        with ThreadPoolExecutor(1) as pool:
            request = pool.submit(respond)
            assert DUTIES.current(path, issuer_uid=os.getuid()) == CURRENT
            nonce = request.result()
            request = pool.submit(respond, True)
            assert Scope(OWNER, TEAM).current(path, issuer_uid=os.getuid()) == {REVIEWER: 1200}
            assert request.result() != nonce
            request = pool.submit(respond)
            with pytest.raises(OSError):
                DUTIES.current(path, issuer_uid=os.getuid() + 1)
            assert request.result() == b""
    with pytest.raises(OSError):
        DUTIES.current(path, issuer_uid=os.getuid())


def test_agent_coverage_intersects_assignment_contact_and_kind_before_exclusions():
    live = replace(
        CURRENT, agents=frozenset({REVIEWER, ACTOR, CONSUMER}), reachable=PEOPLE - {REVIEWER}
    )
    restored = DUTIES.decode(NONCE, live.encode(NONCE))
    assert restored == live
    inv = Participant().invocation()
    assert restored.coverage(DUTIES, pending=inv) == {OTHER}
    assert restored.agents_only().coverage(DUTIES) == {ACTOR, CONSUMER}
    assert not restored.agents_only().coverage(DUTIES, pending=inv)
    assert restored.agents_only().reviewers(inv, DUTIES).resolve(inv).individuals == frozenset()
    current = replace(restored, reachable=PEOPLE).agents_only()
    assert current.coverage(DUTIES, pending=inv) == {REVIEWER}
    assert not replace(current, agents=frozenset()).agents_only().coverage(DUTIES)
    with pytest.raises(ValueError):
        replace(live, agents=frozenset({OUTSIDE}))


@pytest.mark.parametrize("bad", ["missing", "outsider", "duplicate", "malformed"])
def test_invalid_agent_projection_is_unavailable(bad: str):
    raw = json.loads(CURRENT.encode(NONCE))
    if bad == "missing":
        del raw["agents"]
    elif bad == "outsider":
        raw["agents"] = [str(OUTSIDE)]
    elif bad == "duplicate":
        raw["agents"] = [str(REVIEWER), str(REVIEWER)]
    else:
        raw["agents"] = True
    with pytest.raises(ValueError):
        DUTIES.decode(NONCE, json.dumps(raw, sort_keys=True, separators=(",", ":")).encode())
