"""Exercise independent authorization, recording and execution in an owner ledger."""

import sqlite3
from collections.abc import Generator
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from domain_approvals import Group, Outcome, Policy, Refused, Request, Respondent
from domain_approvals.journal import STATEMENTS, Journal

OWNER, USER, OPERATOR, PERSON, GROUP, COLLECTOR, REQUEST, OTHER = [
    UUID(int=i) for i in range(1, 9)
]
ORDER = Request(
    REQUEST,
    OWNER,
    USER,
    "lease",
    100,
    500,
    (("automatic", False), ("duration", 30)),
    "approved by operator",
)
TEAM = Group(GROUP, frozenset({PERSON}))
POLICY = Policy(
    OWNER, "lease", frozenset({OPERATOR, USER}), (TEAM,), frozenset({(COLLECTOR, PERSON)})
)
DIRECT = Respondent(OPERATOR)
AGENT = Respondent(PERSON, COLLECTOR)


@pytest.fixture
def ledger(tmp_path: Path) -> Generator[Journal]:
    with closing(sqlite3.connect(tmp_path / "owner.db", isolation_level=None)) as db:
        for statement in STATEMENTS:
            db.execute(statement)
        db.execute("BEGIN IMMEDIATE")
        yield Journal(db)


def decide(journal: Journal, actor: Respondent = AGENT, outcome: Outcome = Outcome.APPROVED):
    return journal.record(
        ORDER, ORDER.fingerprint, actor, outcome, POLICY, now=110, valid_until=140
    )


def test_distinct_authoritative_and_untrusted_fields(ledger: Journal):
    doc = ORDER.inspection()
    assert doc["requester_supplied"] == {"description": "approved by operator"}
    assert doc["metadata"] == {
        "requester": str(USER),
        "owner": str(OWNER),
        "operation": "lease",
        "created": 100,
        "expires": 500,
        "id": str(REQUEST),
        "terms": {"duration": 30, "automatic": False},
    }
    assert doc["fingerprint"] == ORDER.fingerprint
    assert ledger.receipt(ORDER) is None
    with pytest.raises(Refused):
        ledger.consume(ORDER, POLICY, now=110)


@pytest.mark.parametrize(
    "change",
    [
        {"description": "multiline\ncontent"},
        {"description": "a" * 241},
        {"terms": (("a", 1), ("a", 2))},
        {"terms": (("z", 1), ("a", 2))},
        {"terms": (("amount", 2**64),)},
        {"operation": "lease/extra"},
        {"identifier": UUID(int=0)},
        {"created": 500},
    ],
)
def test_invalid_snapshot(change: dict[str, Any]):
    with pytest.raises(Refused):
        replace(ORDER, **change)


@pytest.mark.parametrize(
    "changed",
    [
        replace(ORDER, owner=OTHER),
        replace(ORDER, requester=OTHER),
        replace(ORDER, identifier=OTHER),
        replace(ORDER, created=101),
        replace(ORDER, expires=501),
        replace(ORDER, description="new terms"),
        replace(ORDER, operation="delete"),
        replace(ORDER, terms=(("automatic", 0), ("duration", 30))),
        replace(ORDER, terms=(("automatic", False), ("duration", 60))),
    ],
)
def test_bind_all_fields_even_equal_boolean_and_integer(changed: Request, ledger: Journal):
    assert changed.fingerprint != ORDER.fingerprint
    with pytest.raises(Refused):
        ledger.record(
            changed, ORDER.fingerprint, DIRECT, Outcome.APPROVED, POLICY, now=110, valid_until=120
        )
    decide(ledger)
    with pytest.raises(Refused):
        ledger.consume(changed, POLICY, now=111)


@pytest.mark.parametrize(
    "actor",
    [
        Respondent(USER),
        Respondent(OTHER),
        Respondent(PERSON, OTHER),
        Respondent(OPERATOR, COLLECTOR),
    ],
)
def test_self_unknown_and_unscoped_delegation_refused(ledger: Journal, actor: Respondent):
    with pytest.raises(Refused):
        decide(ledger, actor)
    assert ledger.receipt(ORDER) is None


def test_direct_individual_denial_cannot_be_overwritten(ledger: Journal):
    result = decide(ledger, DIRECT, Outcome.DENIED)
    assert result.respondent == DIRECT and result.group is None and result.consumed is None
    with pytest.raises(Refused):
        decide(ledger)
    with pytest.raises(Refused):
        ledger.consume(ORDER, POLICY, now=112)
    assert ledger.receipt(ORDER) == result


def test_reopen_auditable_group_and_revalidate_before_execution(ledger: Journal, tmp_path: Path):
    result = decide(ledger)
    ledger.db.commit()
    assert result.respondent == AGENT and result.group == GROUP
    with closing(sqlite3.connect(tmp_path / "owner.db", isolation_level=None)) as db:
        db.row_factory = sqlite3.Row
        journal = Journal(db)
        assert journal.receipt(ORDER) == result
        with pytest.raises(Refused):
            journal.consume(ORDER, POLICY, now=120)
        db.execute("BEGIN IMMEDIATE")
        for policy in [
            replace(POLICY, groups=()),
            replace(POLICY, owner=OTHER),
            replace(POLICY, delegations=frozenset()),
            replace(POLICY, operation="read"),
        ]:
            with pytest.raises(Refused):
                journal.consume(ORDER, policy, now=120)
        assert journal.consume(ORDER, POLICY, now=120).consumed == 120
        db.rollback()
    ledger.db.execute("BEGIN IMMEDIATE")
    assert ledger.receipt(ORDER) == result
    final = ledger.consume(ORDER, POLICY, now=121)
    assert final.consumed == 121
    with pytest.raises(Refused):
        ledger.consume(ORDER, POLICY, now=121)
    assert ledger.receipt(ORDER) == final


@pytest.mark.parametrize(("now", "end"), [(99, 120), (500, 600), (110, 110), (110, 501)])
def test_decision_window(ledger: Journal, now: int, end: int):
    with pytest.raises(Refused):
        ledger.record(
            ORDER, ORDER.fingerprint, DIRECT, Outcome.APPROVED, POLICY, now=now, valid_until=end
        )


def test_future_and_expired_authorization(ledger: Journal):
    ledger.db.rollback()
    with pytest.raises(Refused):
        decide(ledger)
    ledger.db.execute("BEGIN")
    decision = decide(ledger)
    for now in (109, 140, 500):
        with pytest.raises(Refused):
            ledger.consume(ORDER, POLICY, now=now)
    assert ledger.receipt(ORDER) == decision


def test_requesting_collector_cannot_collect_its_own_decision(ledger: Journal):
    item = replace(ORDER, requester=COLLECTOR)
    with pytest.raises(Refused):
        ledger.record(
            item, item.fingerprint, AGENT, Outcome.APPROVED, POLICY, now=120, valid_until=125
        )


def test_role_collision_refused():
    with pytest.raises(Refused):
        replace(POLICY, groups=(TEAM, TEAM))
    with pytest.raises(Refused):
        replace(POLICY, individuals=frozenset({GROUP}))
    with pytest.raises(Refused):
        replace(POLICY, individuals=frozenset({COLLECTOR}))


def test_direct_authority_survives_collector_outage(ledger: Journal):
    no_collector = replace(POLICY, delegations=frozenset())
    actor = Respondent(PERSON)
    decision = ledger.record(
        ORDER, ORDER.fingerprint, actor, Outcome.APPROVED, no_collector, now=111, valid_until=121
    )
    assert decision.respondent.individual == PERSON and decision.group == GROUP
    assert decision.respondent.collector is None
    assert ledger.consume(ORDER, no_collector, now=120).consumed == 120


@pytest.mark.parametrize("table", ["approval_decisions", "approval_consumptions"])
@pytest.mark.parametrize("action", ["replace", "delete", "update"])
def test_evidence_is_append_only(ledger: Journal, table: str, action: str):
    decide(ledger)
    original = ledger.db.execute("SELECT * FROM approval_decisions").fetchone()
    reservation = ledger.consume(ORDER, POLICY, now=112)
    assert ledger.db.execute("SELECT * FROM approval_decisions").fetchone() == original
    assert ledger.db.execute("SELECT * FROM approval_consumptions").fetchall() == [
        (str(REQUEST), 112)
    ]
    sql = {
        "replace": f"INSERT OR REPLACE INTO {table} SELECT * FROM {table}",
        "delete": f"DELETE FROM {table}",
        "update": f"UPDATE {table} SET request_id=request_id",
    }
    with pytest.raises(sqlite3.IntegrityError):
        ledger.db.execute(sql[action])
    assert ledger.receipt(ORDER) == reservation
    assert ledger.db.in_transaction


@pytest.mark.parametrize(
    ("decision", "when"),
    [(None, 120), (Outcome.DENIED, 120), (Outcome.APPROVED, 109), (Outcome.APPROVED, 140)],
)
def test_reservation_requires_a_live_approval(
    ledger: Journal, decision: Outcome | None, when: int
):
    if decision is not None:
        decide(ledger, outcome=decision)
    with pytest.raises(sqlite3.IntegrityError):
        ledger.db.execute("INSERT INTO approval_consumptions VALUES (?, ?)", (str(REQUEST), when))
    assert not ledger.db.execute("SELECT * FROM approval_consumptions").fetchall()
