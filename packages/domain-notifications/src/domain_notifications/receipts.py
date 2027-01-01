"""Provider-owned replay protection for authenticated handoffs."""

from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from uuid import UUID, uuid4

from domain_config.statements import check
from domain_records.state import transaction

from .event import Channel
from .handoff import Dispatch

ROLE = 0x4E505231
LEASE = 10


class Outcome(StrEnum):
    ACCEPTED = "accepted"
    ABSENT = "absent"
    UNKNOWN = "unknown"


type Effect = Callable[[Dispatch], Outcome]
type Admission = Callable[[Dispatch], AbstractContextManager[None]]


def initialize(path: Path) -> None:
    with transaction(path, ROLE, create=True) as db:
        db.execute(
            "CREATE TABLE watermark(slot INTEGER PRIMARY KEY CHECK(slot=1), observed INTEGER NOT NULL) STRICT"
        )
        db.execute("INSERT INTO watermark VALUES(1,0)")
        db.execute("""CREATE TABLE receipts(
            delivery TEXT PRIMARY KEY, intent BLOB NOT NULL, request BLOB NOT NULL,
            expires INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('accepted','absent','unknown')),
            claim TEXT, until INTEGER NOT NULL
        ) STRICT""")
        db.execute("CREATE INDEX expiry ON receipts(expires)")


@dataclass(frozen=True, slots=True)
class Receipts:
    path: Path
    provider: Channel
    now: Callable[[], int]

    def _claim(self, request: Dispatch) -> tuple[UUID | None, bool]:
        """Record uncertainty before the effect. Release SQLite before contacting a provider."""
        delivery = str(request.notice.identifier)
        with transaction(self.path, ROLE) as db:
            now = self.now()
            request.require_current(self.provider, now)
            check(
                db.execute(
                    "UPDATE watermark SET observed=? WHERE slot=1 AND observed<=?", (now, now)
                ).rowcount
                == 1
            )
            db.execute("DELETE FROM receipts WHERE expires<=?", (now,))
            old = db.execute("SELECT * FROM receipts WHERE delivery=?", (delivery,)).fetchone()
            reconcile = False
            if old is not None:
                check(old["intent"] == request.intent_digest())
                if old["request"] != request.digest():
                    check(self.provider is Channel.NTFY and old["state"] == Outcome.ABSENT)
                if old["state"] == Outcome.ACCEPTED:
                    return None, False
                check(now >= old["until"])
                reconcile = old["state"] == Outcome.UNKNOWN
            claim = uuid4()
            db.execute(
                "INSERT OR REPLACE INTO receipts VALUES(?,?,?,?,?,?,?)",
                (
                    delivery,
                    request.intent_digest(),
                    request.digest(),
                    request.notice.expires,
                    Outcome.UNKNOWN,
                    str(claim),
                    now + LEASE,
                ),
            )
            return claim, reconcile

    def _finish(self, request: Dispatch, claim: UUID, result: Outcome) -> None:
        check(type(result) is Outcome)
        with transaction(self.path, ROLE) as db:
            changed = db.execute(
                """UPDATE receipts SET state=?,claim=NULL,until=0
                WHERE delivery=? AND request=? AND claim=?""",
                (result, str(request.notice.identifier), request.digest(), str(claim)),
            )
            check(changed.rowcount == 1)

    def accept(
        self,
        body: bytes,
        *,
        admit: Admission,
        apply: Effect,
        reconcile: Effect,
    ) -> bytes | None:
        """Recheck the binding even on replay. A lost effect uses only owner reconciliation."""
        request = Dispatch.decode(body)
        request.require_current(self.provider, self.now())
        with admit(request):
            claim, probe = self._claim(request)
            if claim is not None:
                try:
                    result = (reconcile if probe else apply)(request)
                except Exception:
                    self._finish(request, claim, Outcome.UNKNOWN)
                    raise
                self._finish(request, claim, result)
                if result is not Outcome.ACCEPTED:
                    return None
            request.require_current(self.provider, self.now())
            return request.accepted()
