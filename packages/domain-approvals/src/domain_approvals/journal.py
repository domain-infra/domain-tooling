"""Keep authenticated decisions and grantor consumption in separate owner records."""

import sqlite3
from dataclasses import dataclass
from uuid import UUID

from domain_approvals import (
    Outcome,
    Policy,
    Refused,
    Request,
    Respondent,
    canonical,
    check,
    instant,
)


def _immutable(table: str) -> tuple[str, ...]:
    """Also reject replacement inserts, even when recursive triggers are off."""
    return (
        f"""CREATE TRIGGER {table}_no_replace BEFORE INSERT ON {table}
        WHEN EXISTS (SELECT 1 FROM {table} WHERE request_id=NEW.request_id)
        BEGIN SELECT RAISE(ABORT, 'Duplicate evidence'); END""",
        *(
            f"""CREATE TRIGGER {table}_no_{action} BEFORE {action} ON {table}
        BEGIN SELECT RAISE(ABORT, 'Immutable evidence'); END"""
            for action in ("update", "delete")
        ),
    )


# A grantor can commit both records in one transaction or reopen between them.
# Each request ID belongs to one owner. Neither table stores notification state.
STATEMENTS = (
    """CREATE TABLE approval_decisions(
        request_id TEXT PRIMARY KEY, statement TEXT NOT NULL,
        respondent TEXT NOT NULL, group_id TEXT, collector TEXT,
        decided INTEGER NOT NULL CHECK(decided>=0),
        valid_until INTEGER NOT NULL CHECK(valid_until>decided),
        outcome TEXT NOT NULL CHECK(outcome IN ('approved','denied'))
    ) STRICT, WITHOUT ROWID""",
    *_immutable("approval_decisions"),
    """CREATE TABLE approval_consumptions(
        request_id TEXT PRIMARY KEY REFERENCES approval_decisions(request_id),
        consumed INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID""",
    *_immutable("approval_consumptions"),
    """CREATE TRIGGER approval_consumptions_require_approval
    BEFORE INSERT ON approval_consumptions
    WHEN NOT EXISTS (
        SELECT 1 FROM approval_decisions WHERE request_id=NEW.request_id
        AND outcome='approved' AND decided<=NEW.consumed AND NEW.consumed<valid_until
    )
    BEGIN SELECT RAISE(ABORT, 'Approval required'); END""",
)

SCHEMA = ";\n".join(STATEMENTS)


@dataclass(frozen=True, slots=True)
class Receipt:
    """Read-only projection of a decision and its optional one-use reservation."""

    respondent: Respondent
    group: UUID | None
    decided: int
    valid_until: int
    outcome: Outcome
    consumed: int | None


@dataclass(frozen=True, slots=True)
class Journal:
    db: sqlite3.Connection

    def record(
        self,
        request: Request,
        reviewed: str,
        respondent: Respondent,
        outcome: Outcome,
        policy: Policy,
        *,
        now: int,
        valid_until: int,
    ) -> Receipt:
        """The owner must first check that the original request is still pending."""
        check(self.db.in_transaction and reviewed == request.fingerprint)
        check(type(outcome) is Outcome)
        basis = policy.basis(request, respondent, now=now)
        instant(valid_until)
        check(now < valid_until <= request.expires)
        try:
            self.db.execute(
                """INSERT INTO approval_decisions
                (request_id,statement,respondent,group_id,collector,decided,valid_until,outcome)
                VALUES (?,?,?,?,?,?,?,?)""",
                (
                    str(request.identifier),
                    canonical(request.statement()),
                    str(respondent.individual),
                    str(basis) if basis else None,
                    str(respondent.collector) if respondent.collector else None,
                    now,
                    valid_until,
                    outcome.value,
                ),
            )
        except sqlite3.IntegrityError:
            raise Refused("Approval refused") from None
        return Receipt(respondent, basis, now, valid_until, outcome, None)

    def receipt(self, request: Request) -> Receipt | None:
        row = self.db.execute(
            """SELECT statement,respondent,group_id,collector,decided,
            valid_until,outcome,consumed FROM approval_decisions
            LEFT JOIN approval_consumptions USING(request_id) WHERE request_id=?""",
            (str(request.identifier),),
        ).fetchone()
        if row is None:
            return None
        check(row[0] == canonical(request.statement()))
        check(request.created <= row[4] < row[5] <= request.expires)
        if row[7] is not None:
            check(row[6] == Outcome.APPROVED and row[4] <= row[7] < row[5])
        return Receipt(
            Respondent(UUID(row[1]), UUID(row[3]) if row[3] else None),
            UUID(row[2]) if row[2] else None,
            row[4],
            row[5],
            Outcome(row[6]),
            row[7],
        )

    def consume(self, request: Request, policy: Policy, *, now: int) -> Receipt:
        """Reserve once, in the transaction that commits the owner's bounded action."""
        check(self.db.in_transaction)
        entry = self.receipt(request)
        if entry is None:
            raise Refused("Approval refused")
        check(entry.outcome == Outcome.APPROVED and entry.consumed is None)
        check(request.created <= entry.decided <= now < entry.valid_until <= request.expires)
        check(policy.basis(request, entry.respondent, now=now) == entry.group)
        try:
            self.db.execute(
                "INSERT INTO approval_consumptions(request_id,consumed) VALUES (?,?)",
                (str(request.identifier), now),
            )
        except sqlite3.IntegrityError:
            raise Refused("Approval refused") from None
        return Receipt(
            entry.respondent, entry.group, entry.decided, entry.valid_until, entry.outcome, now
        )
