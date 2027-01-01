# Delegated operations

Install the pinned `domain-delegation` wheel in each participating System
component. It uses the Python 3.12 standard library and Linux Unix sockets.
Run `mise run test:delegation` for an offline check from a clean wheel.
The publisher and client run in separate processes with a synthetic owner.
The test leaves service-account isolation to the installed participant lab.

## Publish

Resolve the current `Publisher` from enrollment. Its `Route` fixes the stable
owner UUID, enrollment generation, resource and target. Resolve the enrolled
service account to its current numeric UID independently. Replace the
generation when authority is withdrawn or an endpoint is reassigned.

Call `domain_delegation.publisher.publish(grantor)` from the installed
`administrative/__main__.py`. The System supplies the authority UUID,
enrollment generation, protected endpoint directory and active identity
interface. The library verifies the service UID, claims its directory,
opens a credential-checked socket and signals readiness to systemd. Only a
closed, singly linked socket owned by the service can be replaced at startup.

Each connection carries one request. The library checks the current
assignment and resolves the kernel peer against the System identity
directory. An indeterminate operation closes the connection. Read back the
ticket at the owner before continuing. Recheck eligibility for every operation.
Hide private offers and identify visible but ineligible operations explicitly.
Change the policy revision whenever terms or eligibility rules change.

## Request and reconcile

Import `Enrollment` from `domain_delegation.enrollment`. Resolve a public
target using `entry = enrollment.lookup(target)`. Build a `Caller` with
`entry.route` and the active user UUID. Pass `entry` and `caller.query()`
to `enrollment.contact` for authenticated caller-specific offers.
Build an immutable `Operation` from the selected description. Use
`Caller.request` with a new request UUID, the intended consumer UUID and
the advertised inputs. A version 1 publisher rejects every other version.
Each connection carries one canonical JSON request of at most 4 KiB and
one reply of at most 16 KiB. Keep credentials out of packets.

The owner checks the authenticated caller and intended consumer in
`authorize`. Recheck current policy, approvals and the complete request
inside the owner's durable transaction. Scope status and cancellation to
the authenticated ticket. The owner retains responsibility for idempotency,
effects, expiry and reconciliation.

A refusal before dispatch permits no effect. On `Indeterminate`, read the
same ticket with `Caller.query("status", identifier)` and reconcile with
the grantor. Never retry an uncertain effect under a new identifier.

### Fixed terms

Version 0.4 adds a `fixed` input for public identifiers such as a DNS
name or a destination address. The owner validates the identifier in
its own domain and advertises the exact expected `value`. The caller
must echo that text. It appears verbatim in the review, including when
an operation has several distinct destinations. A client that does
not recognize the input type refuses the offer. Use only non-secret
values suitable for discovery by an eligible caller.

## Run a grantor

Install the `grantor` extra on each authority. The CLI only needs the base
package. The extra shares the private SQLite transaction helper from
`domain-records` and the decision journal from `domain-approvals`.
`mise run test:delegation` checks both installations separately. It then installs
Notifications in the disposable test environment and interrupts a decision
reply, a reservation before commit and a reservation after commit. The
grantor recovers from its ledger while delivery retries independently.
An unconfirmed reserved operation keeps its reference private.

1. Enroll the publisher. Create its private directory with mode 0700 and
   call `ledger.initialize(path, owner)` once as the publishing account.
   Keep the resulting 0600 database on persistent storage. Restore lost
   state through owner recovery. Never initialize on a failed open.
2. Implement `fulfillment.Authority` in the participant repo. Derive offers,
   authorization, reviewers and administrator rights from current policy.
   Verify active callers, intended consumers, enrollment, membership,
   prerequisites and scope on every call. Resolve review duties as described
   below. Advance the offer revision on a policy change. A standing operation
   needs its own authorization
   even if shared Approvals is unavailable.
3. Construct `fulfillment.Grantor` with the enrolled UUID, path, authority,
   trusted Unix clock in seconds and request lifetime. Pass it to
   `transport.serve`. Call `review` from an independently authenticated
   Approvals integration with the verified individual and any collector.
   The request ID is scoped to its owner. Reuse it only with identical
   terms. An unavailable review path can leave a request blocked.
4. Have the owner call `fulfill` for an approved ticket. Both standing and
   reviewed operations use this method. It reserves one effect in the
   same transaction that consumes the decision. The resource owner must
   enforce the reference, terms, consumer and deadline at execution. Use
   an authenticated channel and keep credentials at the resource.
5. Return an `Effect` from `observe` only after reading the actual resource.
   It must match every field of the reservation. If delivery is uncertain,
   call `reconcile` with the original ticket. Missing or conflicting evidence
   leaves the ticket in `reconcile` without a usable reference. A crash
   before dispatch can require an owner to fence and revoke the attempt.
   Never use a second ticket to retry an unresolved effect.
6. Enforce ongoing operations through `use` with a freshly authenticated
   consumer and a fixed owner callback. A one-time operation exposes only
   its result. Enforce expiry and withdrawal at the resource independently
   of periodic cleanup. `revoke` checks the authenticated administrator
   and withdraws ledger authorization. The owner also retires any external
   resource or installed credential through its own lifecycle.

Keep callbacks bounded. They run under the owner transaction and cannot
reenter the same store. Persist the owner's resource evidence separately
from the administrative record so that reconciliation can detect drift.


## Approval recipients

For an operation requiring one decision, return a fresh
`fulfillment.Reviewers(policy, reachable)` from `Authority.reviewers`.
Build the approval policy with the advertised responsible user or group,
all other explicitly authorized individuals and groups, their current
memberships and allowed collector delegations. Keep additional identities
private. An unavailable membership authority must fail closed.

Use `reachable` for the individuals who currently have a verified contact
and an authorized means to decide. A contact alone never authorizes a
decision. The grantor intersects these sets and excludes the requester
and intended consumer. No remaining reviewer leaves the request blocked.
Recheck coverage before changing a duty or withdrawing an ordinary route.

Use `Grantor.recipients(ticket)` only inside the owner to route notices.
It returns each eligible person once, in stable order. Recheck the current
set at each handoff and use independent delivery state per recipient.
Never copy the list into a public offer. Continue to authenticate each
actual respondent and collector independently. Review can proceed through
any remaining eligible duty, with the first committed outcome authoritative.
The decision records the individual, collector and exact basis of review.
A change of basis requires fresh authorization before fulfillment.

Keep authority and delivery separate after consumption. The resource
owner checks the current consumer, policy, prerequisites and grant on
every use. A delivery receipt or retry cannot release a second effect.

### Resolve several duties together

Install the grantor extra. Pin one `roster.Duties` to the enrolled route,
individual UUIDs and group UUIDs at both ends of a protected local socket.
The System reads every assigned subject under one publication lock. Build
one `Roster` with the active System UUID and UID pairs, every enrolled group
(including empty ones), and the people with verified contact and decision
routes. Include only the enrolled people and current group members.
Return `roster.encode(challenge)` for the received 16-byte challenge.
The caller cannot select subjects. The response contains no addresses.

At the owner use `duties.current(path, issuer_uid=uid)` and select only
the duties assigned to this operation. Call
`roster.reviewers(invocation, selected, delegations=collectors)` for
each current check. The owner supplies collector permissions. A replacement
registration needs a fresh enrollment generation. Never reuse a previous
observation when the socket, identity, generation or response check fails.

Before changing membership or contact availability, project all changes
together under the private duty assignment. Set `proposed=True` when
building and decoding this separate coverage check. Check
`roster.coverage(selected)` for ongoing responsibilities and
`roster.coverage(selected, pending=invocation)` for each outstanding
request to exclude the requester and consumer. The owner still checks
individual authority, delivery requirements and quorum. Refuse an
uncovered change before committing it. A proposal cannot serve a decision.

Supply `agents` as the subset of assigned accounts whose current verified
profile is an agent. Include this field in both complete roster projections,
even when empty. Keep contacts, thread references and login names private.
Deploy the System issuer and consumers together. A mismatched roster format
must fail closed.

For a grantor taking decisions only from agents, use `roster.agents_only()`
before resolving live reviewers. Pass `agents_only=True` to
`coverage.check_coverage` for the proposed roster. Both checks intersect
membership with verified reachability and account kind before considering
pending requests. Use the complete roster channel even for one group.
A group-only membership packet cannot prove the account kind. Never query
the System from inside a proposed coverage check. Recheck the live account
and authenticate the connected peer when taking a decision.

## Connect a local resource owner

For a separate service on the System host, give the System publisher a
read-only mount of the host administrator's owner socket directory. The
administrator creates a sequenced-packet socket named for the enrolled
resource with the suffix `.sock`. Keep the directory and socket under the
same administrative ownership. Set `SO_PASSCRED` before listening. The
grantor service can run as an unprivileged account with the inherited
listener. Protect its state separately.

On the System, pass `relay.Relay(service)` to `publisher.publish` using the
same enrolled `publisher.Service` owner and generation. Relay uses the base
distribution. It checks the current enrollment and socket on each exchange.
A replacement before sending stops the exchange. Loss or replacement after
sending requires ticket readback. Only the enrolled publisher can forward a
caller's delegated request. It first resolves the user from the System peer.

Install the grantor extra on the owner. Supply `owner.Endpoint` with the
fixed route and distinct host UIDs in `Channels`, a current assignment
reader, the grantor, an active UID resolver and the two typed callbacks.
Use the UIDs as observed by the owner, accounting for any user namespace.
Keep service identities outside the pool of ordinary users. For each accepted
connection call `endpoint.serve(peer)` once and close it. Bound concurrency
and close on transport, database or indeterminate errors. Never resubmit
a request or convert a missing reply into a refusal.

* Only an independently authenticated collector UID may present a human
  decision. Assign its stable collector UUID in the channel mapping and
  authorize each collector and individual pair through the owner policy.
* Return a current `User` from the peer UID resolver. Only a verified
  agent account can review directly. A supplied identity can only confirm
  the reviewer established by the channel.
* The operation callback accepts the authenticated caller and version 1
  admin run packet. Authorize the exact operation and reference at use
  through the grantor. Return the same fields with a Boolean `result`.
* To enable agent notices, supply the endpoint's `lookup` callback. Use a
  fresh UUID account observation for this publisher. Return its `User`,
  return `None` for authenticated absence and propagate observation failures.
  Only the System channel may query `agent-notice` version 2. It supplies the
  enrolled owner, target, resource, individual and fresh UUID challenge.
  The endpoint echoes these fields with a pending ID and validity window
  or an empty result. Listing, inspection, decisions and notice checks
  use the endpoint's full route, including the generation. The System
  repeats the query before handoff. A notice confers no authority.
* The System peer may also ask for coverage through `system_query`.
  Refuse unsupported requests. For one common reviewer policy per route,
  call `coverage.check_coverage` with the enrolled duties and a predicate
  for supported decision channels. It handles both the single group and
  complete roster forms, excludes the requester and consumer on pending
  tickets and authenticates no decisions. More restrictive policies must
  apply their own eligibility and quorum requirements.

The [installed exercise](../../tools/installed_fulfillment.py) and
[transport tests](../../tests/source/test_owner_transport.py) use
disposable identities. The adopter supplies the active System directory,
membership and contact checks, collector setup and local resource action.

### Check a System account

Give each authorized grantor a protected, issuer-owned stream socket for one
publisher and target. Pin the System publisher UID, route including generation
and listening UID locally. Translate a user peer UID through the installed
namespace mapping before calling `accounts.Lookup(publisher, uid).current(path,
issuer_uid=...)`. Return the observed `account.user` to the endpoint. To check
continued eligibility by stable identity, pass the UUID in place of the UID.
A verified inactive account returns `None`. Missing evidence raises an error.
Neither case permits use. Never cache observations or infer the account kind
from a request.

The issuer reads a 16-byte challenge and one selector through EOF. Use
`Lookup.parse` with the current publisher and the remaining four bytes for a
System UID or sixteen for an individual UUID. Return `lookup.reply` from the
locked active publication. Keep the membership-only socket separate. Expose
neither socket to the subject or the publisher. The result carries only
the individual, System UID and agent flag plus the request bindings.
