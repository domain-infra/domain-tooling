"""Check the separately installed approvals wheel without application dependencies."""

import sqlite3
from contextlib import closing
from importlib.util import find_spec
from uuid import UUID

from domain_approvals import Outcome, Policy, Request, Respondent
from domain_approvals.journal import STATEMENTS, Journal
from domain_approvals.transport import LOCAL, SYSTEM


def main() -> None:
    if not LOCAL.is_absolute() or not SYSTEM.is_absolute() or LOCAL == SYSTEM:
        raise ValueError("Owner adapter paths missing")
    for package in ("domain_cli", "domain_devtools", "domain_notifications", "aiohttp", "fido2"):
        if find_spec(package) is not None:
            raise ValueError("Unexpected application dependency")
    key, owner, user, reviewer = [UUID(int=n) for n in range(1, 5)]
    request = Request(key, owner, user, "trial", 1, 60, (("limit", 2),))
    policy = Policy(owner, "trial", frozenset({reviewer}))
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as db:
        for statement in STATEMENTS:
            db.execute(statement)
        db.execute("BEGIN IMMEDIATE")
        journal = Journal(db)
        journal.record(
            request,
            request.fingerprint,
            Respondent(reviewer),
            Outcome.APPROVED,
            policy,
            now=10,
            valid_until=30,
        )
        if journal.consume(request, policy, now=11).consumed != 11:
            raise ValueError("Reservation missing")
        db.commit()


if __name__ == "__main__":
    main()
