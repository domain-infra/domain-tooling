"""Evaluate proposed assignments without consulting or mutating the System publication."""

import hashlib
from collections.abc import Callable
from dataclasses import replace
from uuid import UUID

from domain_approvals import Group, canonical
from domain_approvals.eligibility import Scope

from domain_delegation.fulfillment import Grantor
from domain_delegation.ledger import write
from domain_delegation.roster import Duties, Roster
from domain_delegation.schema import Message, Refused, check, key, mapping, natural


def check_coverage(
    grantor: Grantor,
    duties: Duties,
    packet: Message,
    enabled: Callable[[UUID, int], bool],
    *,
    agents_only: bool = False,
) -> Message:
    """One independently reachable reviewer for this route and for every pending ticket."""
    check(type(agents_only) is bool)
    route = duties.route
    check(grantor.owner == route.owner and natural(packet["version"]) == 1)
    data = mapping(packet["projection"])
    raw = canonical(data).encode("ascii")
    value = data["challenge"]
    if type(value) is not str or len(value) != 32:
        raise Refused
    nonce = bytes.fromhex(value)
    check(len(nonce) == 16 and nonce.hex() == value and any(nonce))
    fields = {"version", "command", "projection"}
    response: Message = {"version": 1}
    if packet["command"] == "check-reviewers":
        check(packet.keys() == fields)
        proposal = duties.decode(nonce, raw, proposed=True)
        response["projection_sha256"] = hashlib.sha256(raw).hexdigest()
    else:
        check(
            packet["command"] == "check-coverage"
            and packet.keys() == fields | {"target", "resource"}
        )
        check(packet["target"] == route.target and packet["resource"] == route.resource)
        # The single-group membership format has no verified account kinds.
        check(not agents_only and not duties.individuals and len(duties.groups) == 1)
        (group,) = duties.groups
        people = Scope(route.owner, group).decode(nonce, raw)
        members = frozenset(people)
        proposal = Roster(
            duties,
            frozenset(people.items()),
            frozenset({Group(group, members)}),
            members,
            proposed=True,
        )
        response.update(owner=str(route.owner), group=str(group), challenge=value)
    if agents_only:
        proposal = proposal.agents_only()
    permitted = frozenset(person for person, uid in proposal.users if enabled(person, uid) is True)
    candidate = replace(proposal, reachable=proposal.reachable & permitted)
    covered = bool(candidate.coverage(duties))
    if covered:
        with write(grantor.path, grantor.owner, grantor.clock) as tx:
            for row in tx.db.execute(
                "SELECT id FROM requests WHERE state IN ('pending','blocked') AND expires>?",
                (tx.now,),
            ):
                item = tx.lookup(key(row["id"]))
                if item is None:
                    raise Refused
                if not candidate.coverage(duties, pending=item.invocation):
                    covered = False
                    break
    return response | {"covered": covered}
