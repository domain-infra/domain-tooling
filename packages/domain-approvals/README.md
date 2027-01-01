# Domain approvals

Use the Python 3.12 or newer wheel in the resource owner's own application.
The package depends only on the standard library. It supplies immutable
review terms and a decision journal. The owner authenticates every caller,
manages requests and enforces resource policy.

## Direct owner workflow

1. Keep standing authorizations separate. For an operation requiring review,
   retain a durable request ID, verified requester, operation, owner, creation
   and expiry times in UTC seconds and the exact, sorted terms. Use stable
   identifiers. Identify the intended resource and bound all effects. A changed
   request needs a new ID. Keep requester commentary in the optional description
   and label it as untrusted wherever shown. Never put secrets in requests.
2. Expose pending requests through authenticated owner administration.
   Authorize the individual before listing or showing a request. Present
   `Request.inspection()` with the owner metadata, untrusted description and
   fingerprint. Supply that fingerprint when responding. It identifies what
   was reviewed. Anyone with the statement can compute it.
3. Use the current owner `Policy` for that operation. Derive `Respondent` from
   trusted authentication. The owner may delegate a specific individual's
   decision collection to a particular collector. Authenticate that channel
   independently and require the explicit pair. An authorized individual may
   qualify through membership in an eligible group. Preserve the individual,
   any group basis and the collector for audit. Deny requester self-approval.
4. Use the journal inside the same owner transaction as the request transition.
   A terminal request must never return to pending. Expose status to authorized
   callers and handle cancellation, loss of authorization and expiry locally.
   A missing or invalid decision cannot authorize an operation.

## Owner transaction

During initialization, execute each statement in
`domain_approvals.journal.STATEMENTS` in order within the owner's schema
transaction. For a single initialization script, embed the equivalent
`SCHEMA` SQL between the transaction boundaries in that script.
Enroll a fresh database for this schema. Use explicit
transactions with rollback on failure. The journal never commits or
reopens the database.

Approvals records the authenticated decision in `approval_decisions`.
The grantor records one reservation in `approval_consumptions`, keyed
by the same owner-scoped request ID. Both tables are append-only.
`Journal.receipt` joins the records for readback. No administrative
operation should edit the decision to mark it handled. The owner can
commit both records together or reopen the decision before reservation.
A missing reservation means the owner has no evidence of consumption.
A committed reservation with an uncertain effect requires readback
from the resource before exposing any reference.

Notifications owns its own store. A delivery can be retried under the
same notification ID. Neither a delivery receipt nor a repeated request
authorizes another reservation.

Call `Journal.record` only on a pending, unchanged request. Apply denials
immediately. Approvals require a second check when reserving execution.
In a write transaction, re-read the request, its binding, any cancellation
or revocation and all current owner limits. Supply a fresh policy and clock
to `Journal.consume`. Commit the one-use reservation together with the owner's
bounded action or durable provisioning obligation. Keep any grant within
the recorded expiry. Recheck policy at actual provisioning and use. Keep
requests and receipts for the owner's audit and replay-protection period.

Notification eligibility is independent of review eligibility. Optional
interfaces can collect decisions only for explicitly delegated people.
A positive receipt cannot grant access by itself.

## Client contract

Use `domain_approvals.client.query` to construct one versioned list, show,
approve or deny message. A trusted integration may add the authenticated
individual for comparison with transport credentials. Send one packet on a
pinned owner channel. Use `decode` with the sent query and the complete
reply. It rejects duplicate keys, inconsistent statements and ambiguous
decisions. Limit each reply to 4096 ASCII bytes and each list to 64 distinct
pending UUIDs. A `Denied` exception means the owner explicitly refused.
A decode failure leaves the result unknown. Avoid automatic submission
retries.

## Membership observations

Use `eligibility.Scope.current` for one enrolled group. When a decision
depends on several groups or individuals, use the grantor extra of
`domain-delegation` and its `roster.Duties.current` to observe all of
them together. Both protocols check the local issuer UID and bind the
response to a fresh challenge sent over a protected Unix socket. A
transport reply alone conveys no authority.
