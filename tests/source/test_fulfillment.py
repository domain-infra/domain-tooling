"""Adversarial lifecycle tests for the shared per-authority grantor."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from domain_approvals import Group, Outcome, Respondent
from domain_approvals.client import query
from domain_delegation import Invocation, Operation
from domain_delegation.fulfillment import Grantor
from domain_delegation.ledger import Effect, initialize
from domain_delegation.schema import Refused, key

from tools.installed_fulfillment import (
    ACTOR,
    ADMIN,
    APPROVER,
    CALLER,
    COLLECTOR,
    CONSUMER,
    OWNER,
    REVIEWER,
    TEAM,
    Participant,
    approve,
    installed,
    interrupted,
    overlapping,
)


@pytest.fixture
def resource() -> Participant:
    return Participant()


@pytest.fixture
def grantor(resource: Participant, tmp_path: Path) -> Grantor:
    tmp_path.chmod(0o700)
    path = tmp_path.resolve() / "operations.sqlite"
    initialize(path, OWNER)
    return resource.grantor(path)


def pending(owner: Grantor, resource: Participant) -> Invocation:
    inv = resource.invocation()
    result = owner.request(inv)
    assert result["state"] == "pending" and result["reference"] is None
    return inv


@pytest.mark.parametrize("lifetime", ["once", "durable", "lease"])
@pytest.mark.parametrize("standing", [True, False])
def test_recover_exact_effect(lifetime: str, standing: bool):
    with TemporaryDirectory(dir="/tmp") as folder:
        installed(Path(folder).resolve(), lifetime, standing)


def test_reviewer_scope_and_immutable_terms(resource: Participant, grantor: Grantor):
    inv = pending(grantor, resource)
    identifier = inv.ticket.identifier
    assert grantor.outstanding(APPROVER) == (identifier,)
    request = grantor.inspect(identifier, APPROVER)
    terms = dict(request.terms)
    assert terms["domain_consumer"] == str(inv.consumer)
    assert terms["domain_generation"] == str(inv.ticket.caller.route.generation)
    assert terms["project"] == "fixture" and terms["seconds"] == 30
    for actor in (
        Respondent(ACTOR),
        Respondent(CONSUMER),
        Respondent(REVIEWER, ADMIN),
        Respondent(ADMIN),
        Respondent(COLLECTOR),
    ):
        assert grantor.outstanding(actor) == ()
        with pytest.raises(ValueError):
            grantor.inspect(identifier, actor)
        with pytest.raises(ValueError):
            grantor.decide(identifier, actor, request.fingerprint, Outcome.APPROVED, 110)
    for wrong in (
        replace(request, operation="change"),
        replace(request, expires=101),
        replace(request, requester=ADMIN),
    ):
        with pytest.raises(ValueError):
            grantor.decide(identifier, APPROVER, wrong.fingerprint, Outcome.APPROVED, 110)
    assert (
        grantor.decide(identifier, APPROVER, request.fingerprint, Outcome.DENIED, 110).outcome
        == Outcome.DENIED
    )
    with pytest.raises(ValueError):
        grantor.decide(identifier, APPROVER, request.fingerprint, Outcome.APPROVED, 110)
    assert grantor.fulfill(inv.ticket)["state"] == "denied" and not resource.attempts


@pytest.mark.parametrize(
    "change", ["withdraw", "policy", "revision", "retire", "expire", "cancel", "revoke"]
)
def test_approval_is_not_authorization_at_dispatch(
    change: str, resource: Participant, grantor: Grantor
):
    inv = pending(grantor, resource)
    approve(grantor, inv)
    assert grantor.status(inv.ticket)["state"] == "approved" and not resource.effects
    if change == "withdraw":
        resource.members = frozenset()
    elif change == "policy":
        resource.active = False
    elif change == "revision":
        resource.revision = uuid4()
    elif change == "retire":
        resource.route = replace(resource.route, generation=uuid4())
    elif change == "expire":
        resource.now = 120
    elif change == "cancel":
        grantor.cancel(inv.ticket)
    elif change == "revoke":
        grantor.revoke(inv.ticket, ADMIN)
    item = grantor.fulfill(inv.ticket)
    assert item["state"] in {"revoked", "cancelled", "expired"} and item["reference"] is None
    assert not resource.attempts
    with pytest.raises(ValueError):
        approve(grantor, inv)


def test_coverage_outage_and_independent_authority(grantor: Grantor, resource: Participant):
    resource.reachable = False
    original = resource.invocation()
    assert grantor.request(original)["state"] == "blocked"
    assert grantor.outstanding(APPROVER) == ()
    assert grantor.fulfill(original.ticket)["state"] == "blocked" and not resource.attempts
    resource.reachable = True
    resource.members = frozenset({ACTOR, CONSUMER})
    assert grantor.status(original.ticket)["state"] == "blocked"
    resource.members = frozenset({REVIEWER})
    assert grantor.outstanding(APPROVER) == (original.ticket.identifier,)
    approve(grantor, original)
    resource.reachable = False
    with pytest.raises(ConnectionError):
        grantor.fulfill(original.ticket)
    assert not resource.attempts
    resource.standing = True
    direct = resource.invocation()
    assert grantor.request(direct)["state"] == "approved"
    assert grantor.fulfill(direct.ticket)["state"] == "active"
    assert resource.attempts == [direct]


def test_scope_and_replay(grantor: Grantor, resource: Participant):
    inv = pending(grantor, resource)
    assert grantor.request(inv) == grantor.status(inv.ticket)
    for wrong in (
        replace(inv, consumer=ADMIN),
        replace(inv, terms=(("project", "fixture"), ("seconds", 31))),
        replace(inv, ticket=replace(inv.ticket, caller=replace(CALLER, identity=ADMIN))),
    ):
        with pytest.raises(ValueError):
            grantor.request(wrong)
    with pytest.raises(ValueError):
        grantor.status(replace(inv.ticket, caller=replace(CALLER, identity=ADMIN)))
    with pytest.raises(ValueError):
        grantor.revoke(inv.ticket, ACTOR)
    assert grantor.cancel(inv.ticket)["state"] == "cancelled"
    assert grantor.request(inv)["state"] == "cancelled" and not resource.effects


def test_worker_race_and_decision_race(resource: Participant, grantor: Grantor):
    inv = pending(grantor, resource)
    identifier = inv.ticket.identifier
    review = grantor.inspect(identifier, APPROVER)

    def attempt(_: int) -> bool:
        try:
            grantor.decide(identifier, APPROVER, review.fingerprint, Outcome.APPROVED, 120)
        except ValueError:
            return False
        return True

    with ThreadPoolExecutor(4) as workers:
        assert sum(workers.map(attempt, range(4))) == 1
        responses = list(workers.map(grantor.fulfill, [inv.ticket] * 4))
    final = grantor.status(inv.ticket)
    assert final["state"] == "active"
    assert all(x == final or x["state"] == "reconcile" for x in responses)
    assert resource.attempts == [inv]
    with closing(sqlite3.connect(grantor.path)) as db:
        assert db.execute("SELECT consumed FROM approval_consumptions").fetchall() == [(100,)]
        assert [s for (s,) in db.execute("SELECT state FROM transitions ORDER BY sequence")] == [
            "pending",
            "approved",
            "reconcile",
            "active",
        ]


def test_ambiguous_interruption_requires_readback(resource: Participant, grantor: Grantor):
    inv = pending(grantor, resource)
    approve(grantor, inv)
    resource.fault = "before"
    with pytest.raises(ConnectionError):
        grantor.fulfill(inv.ticket)
    restarted = resource.grantor(grantor.path)
    for result in (
        restarted.reconcile(inv.ticket),
        restarted.fulfill(inv.ticket),
        restarted.request(inv),
    ):
        assert result["state"] == "reconcile" and result["reference"] is None
    assert resource.attempts == [inv] and not resource.effects
    assert restarted.revoke(inv.ticket, ADMIN)["state"] == "revoked"
    assert restarted.reconcile(inv.ticket)["state"] == "revoked"


def active(resource: Participant, grantor: Grantor) -> tuple[Invocation, UUID]:
    inv = pending(grantor, resource)
    approve(grantor, inv)
    return inv, key(grantor.fulfill(inv.ticket)["reference"])


def test_consumer_and_wrong_resource_readback(resource: Participant, grantor: Grantor):
    inv, reference = active(resource, grantor)
    effect = resource.effects[reference]
    calls: list[Effect] = []

    def access(user: UUID) -> None:
        grantor.use(user, reference, lambda _, result: calls.append(result))

    with pytest.raises(Refused):
        access(ACTOR)
    for changed in (
        replace(effect, consumer=ACTOR),
        replace(effect, deadline=150),
        replace(effect, reference=uuid4()),
        replace(effect, fingerprint="stale"),
    ):
        resource.effects[reference] = changed
        with pytest.raises(Refused):
            access(CONSUMER)
        result = grantor.reconcile(inv.ticket)
        assert result["reference"] is None and result["state"] == "reconcile"
    assert not calls
    resource.effects[reference] = effect
    assert grantor.reconcile(inv.ticket)["state"] == "active"
    access(CONSUMER)
    assert calls == [effect]
    resource.active = False
    with pytest.raises(ValueError):
        access(CONSUMER)
    resource.active = True
    with pytest.raises(ValueError):
        access(CONSUMER)
    assert calls == [effect]


def test_expiry_during_readback(
    resource: Participant, grantor: Grantor, monkeypatch: pytest.MonkeyPatch
):
    inv, ref = active(resource, grantor)

    def delayed(reference: UUID) -> Effect:
        resource.now = 130
        return resource.effects[reference]

    monkeypatch.setattr(resource, "observe", delayed)
    with pytest.raises(Refused):
        grantor.use(CONSUMER, ref, lambda _request, _effect: pytest.fail("past deadline"))
    assert grantor.status(inv.ticket)["state"] == "expired"


def test_private_authority_state_and_time(grantor: Grantor, resource: Participant):
    inv, ref = active(resource, grantor)
    with pytest.raises(FileExistsError):
        initialize(grantor.path, OWNER)
    with pytest.raises(ValueError):
        replace(grantor, owner=ADMIN).status(inv.ticket)
    resource.now = 99
    with pytest.raises(ValueError):
        grantor.status(inv.ticket)
    resource.now = 100
    grantor.path.chmod(0o644)
    with pytest.raises(ValueError):
        grantor.status(inv.ticket)
    grantor.path.chmod(0o600)
    with closing(sqlite3.connect(grantor.path)) as db, db:
        # Simulate storage damage beyond the normal append-only writer.
        db.execute("DROP TRIGGER approval_decisions_no_delete")
        db.execute("DELETE FROM approval_decisions")
    with pytest.raises(ValueError):
        grantor.use(CONSUMER, ref, lambda _request, _effect: pytest.fail("lost proof"))
    grantor.path.rename(grantor.path.with_suffix(".old"))
    with pytest.raises(FileNotFoundError):
        grantor.status(inv.ticket)
    assert not grantor.path.exists()


def test_approval_transport_is_bound_to_independent_reviewer(
    resource: Participant, grantor: Grantor
):
    inv = pending(grantor, resource)
    review = grantor.inspect(inv.ticket.identifier, APPROVER)
    message = query(
        "approve", str(inv.ticket.identifier), review.fingerprint, 120, individual=str(REVIEWER)
    )
    for changes in (
        {"identity": str(ADMIN)},
        {"version": True},
        {"review": "task"},
        {"until": True},
        {"shell": "unavailable"},
    ):
        with pytest.raises(ValueError):
            grantor.review(APPROVER, message | changes)
    assert grantor.status(inv.ticket)["state"] == "pending"
    grantor.review(APPROVER, message)
    assert grantor.status(inv.ticket)["deadline"] == 120
    resource.now = 120
    assert grantor.fulfill(inv.ticket)["state"] == "expired"
    assert not resource.attempts


def test_interrupted_decision_consumption_and_delivery(tmp_path: Path):
    tmp_path.chmod(0o700)
    interrupted(tmp_path.resolve())


def test_independent_notifications_and_membership_changes(tmp_path: Path):
    tmp_path.chmod(0o700)
    overlapping(tmp_path)


def test_multiple_responsibilities_overlap_without_disclosing_private_roles(
    grantor: Grantor, resource: Participant
):
    named, group, outsider = uuid4(), uuid4(), uuid4()
    resource.named = frozenset({named, ACTOR, CONSUMER})
    resource.additional = (Group(group, frozenset({named, REVIEWER, ACTOR, CONSUMER})),)
    inv = pending(grantor, resource)
    ticket = inv.ticket
    assert grantor.recipients(ticket) == tuple(sorted([named, REVIEWER]))
    assert grantor.outstanding(Respondent(named)) == (ticket.identifier,)
    request = grantor.inspect(ticket.identifier, Respondent(named))
    description = grantor.describe(CALLER)[0].describe()
    assert description["responsible"] == {"kind": "group", "id": str(TEAM)}
    assert all(str(person) not in str(description) for person in (named, REVIEWER, group))
    for person in (ACTOR, CONSUMER, outsider, group, TEAM):
        with pytest.raises(ValueError):
            grantor.inspect(ticket.identifier, Respondent(person))
    receipt = grantor.decide(
        ticket.identifier, Respondent(named), request.fingerprint, Outcome.APPROVED, 120
    )
    assert receipt.respondent.individual == named and receipt.group is None
    # Group membership cannot silently replace the recorded individual authority.
    resource.named = frozenset()
    assert grantor.fulfill(ticket)["state"] == "revoked"
    assert not resource.effects


@pytest.mark.parametrize("kind", ["user", "group"])
def test_unassigned_responsibility_cannot_delegate(
    kind: str, resource: Participant, grantor: Grantor
):
    inv = resource.invocation()
    alternate = Operation(
        inv.offer.describe() | {"responsible": {"kind": kind, "id": str(uuid4())}}
    )
    with pytest.raises(Refused):
        grantor.policy(replace(inv, offer=alternate))


def test_direct_responsible_user_and_group_reviewers(resource: Participant):
    inv = resource.invocation()
    named = uuid4()
    selected = replace(
        inv,
        offer=Operation(
            inv.offer.describe() | {"responsible": {"kind": "user", "id": str(named)}}
        ),
    )
    resource.named = frozenset({named})
    resource.offline = frozenset({named})
    live = resource.reviewers(selected).resolve(selected)
    assert not live.individuals and live.groups == (Group(TEAM, frozenset({REVIEWER})),)


def test_opposing_decisions_from_distinct_reviewers(resource: Participant, grantor: Grantor):
    other = uuid4()
    resource.named = frozenset({other})
    inv = pending(grantor, resource)
    ticket = inv.ticket
    barrier = Barrier(2, timeout=10)
    choices = [(APPROVER, Outcome.APPROVED), (Respondent(other), Outcome.DENIED)]

    def respond(choice: tuple[Respondent, Outcome]) -> bool:
        actor, outcome = choice
        request = grantor.inspect(ticket.identifier, actor)
        barrier.wait()
        try:
            receipt = grantor.decide(ticket.identifier, actor, request.fingerprint, outcome, 120)
        except ValueError:
            return False
        assert receipt.respondent == actor and receipt.outcome == outcome
        return True

    with ThreadPoolExecutor(2) as pool:
        answers = list(pool.map(respond, choices))
        assert sum(answers) == 1
        list(pool.map(grantor.fulfill, (ticket, ticket)))
    assert grantor.status(ticket)["state"] == ("active" if answers[0] else "denied")
    assert len(resource.attempts) == len(resource.effects) == int(answers[0])
    assert not grantor.recipients(ticket)
    with closing(sqlite3.connect(grantor.path)) as db:
        assert db.execute("SELECT count(*) FROM approval_decisions").fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM approval_consumptions").fetchone() == (
            int(answers[0]),
        )
