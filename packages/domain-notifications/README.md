# Domain notifications

This library separates owner publication from authorized delivery. It needs
Python 3.12 or later, compatible domain-records and domain-config wheels,
and a trusted Minisign binary for signed publications. No server is required.

## Publish and consume

The owner chooses a stable event ID, issuer, subject, user or group audience,
category, severity and validity window up to one day. The versioned
[fields](src/domain_notifications/event.py) accept fixed categories. Keep
message content, credentials, destination addresses and links out of the event.
An approval reminder grants no authority to decide.

Use [Feed](src/domain_notifications/feed.py) with the expected domain, issuer
and audience. Publish to the issuer's scoped, create-only event stream.
Protect the metadata in transit and at rest. Restrict read access to the
authorized consumer for this audience. Do not treat possession of an ID as
authorization. A successful write confirms publication only.

Use a bounded reader and an independent issuer verification key. Keep the
expected sequence and the prior high-water mark per feed. On an ambiguous
write, retrieve the exact sequence and compare the verified event before
retrying. Preserve the event ID. A consumer must verify the subject and
authorized event categories before acting. Advance its cursor only after
durable submission. Handle gaps and expired events through explicit owner
policy. Inspect a retrieved object with the [CLI](../domain-cli/README.md#inspect-an-owner-notification).

## Deliver independently

Initialize [delivery state](src/domain_notifications/delivery.py) once per
domain in a dedicated mode 0700 directory under trusted parents. Reopen the
file as its owner. Missing, shared or mismatched state fails closed. Protect
the file and any backups as recipient metadata. SQLite limits each store to
8192 pages. Expired events become eligible for pruning seven days after
expiry on the next submission. Stop and reconcile a full store before retrying.

1. Supply a current directory of grants, stable group memberships and
   ordered, verified route versions. Use the System's recipient preferences
   and a distinct version UUID for each device or assigned thread. Keep
   provider addresses and subscription credentials out of this queue.
   The embedding owner authenticates issuers and users.
   Derive the caller from an authenticated channel or verified feed. Never
   use a caller-supplied ID by itself. Expose preferences and inbox reads
   only to the authenticated recipient. Preserve required duty notifications.
2. Submit an event once per issuer and event ID. A repeat with identical
   fields is safe. Resolve the initial audience once. Refresh authorization
   at each claim and before external handoff. A new member cannot acquire
   pending deliveries. A replacement device or thread cannot inherit an
   older delivery. At claim time skip withdrawn versions, allowing only
   fallback versions present at submission and still verified now.
   A collector with a directory for only one event must use `attempt`
   with that event and recipient. The operation returns no state for
   newly added members. It preserves earlier work for the same subject
   and does not claim or revoke another collector's deliveries.
3. Use a bounded adapter for each authorized route. Resolve the recipient
   to an independently authorized destination. A wake requires a live
   binding to the exact thread. Check revocation and scope inside the
   adapter. A minimal notice carries the recipient, route version,
   category, severity, expiry and stable delivery ID. Return only the same ID on acceptance.
   Keep the adapter timeout below the 30-second claim window and the event
   lifetime. An ambiguous send can repeat. Require idempotent sinks.
4. Inspect durable receipts for delivered, failed, expired and revoked
   outcomes. Each ordered route gets two attempts with exponential
   retry delay capped at 32 seconds. On exhaustion the next eligible
   route can receive the same logical notice. No outcome recursively generates another alert.

For critical events provide an independently authenticated path to submit
the same owner event directly when the publication path is unavailable.
Reuse the same durable consumer or deduplicate by delivery ID at the sink.
Test publication, fallback and receipt handling separately. Final delivery
assurance belongs to the participant operating those paths.

## Private provider handoff

Use one [dispatch](src/domain_notifications/handoff.py) per logical
delivery. Obtain the recipient, route version and opaque binding from
the private registry. Include an issuer and subject reference only for
the hosting app. An approval reference identifies the grantor and request.
The human provider uses its own approved portal origin and fixed invitation.
No requester content, URL, topic, thread, credentials or decisions travel
in the dispatch.

Provision separate service identities and an exact peer certificate under
each owner. The sender constructs an [endpoint](src/domain_notifications/transport.py)
from the enrollment. Only POST the canonical request to `/v1/notifications`.
Use a two-second connection timeout and verify the server certificate and
host before sending. After the authenticated POST, allow seven seconds for
the hosting app to return a receipt. Its six-second relay covers the live
assignment and duty checks. Human receipt reads retain the two-second
timeout. Check expiry again before accepting either receipt.

The receiver must
require client authentication, verify the enrolled peer on that connection
and enforce the method, path, JSON type and bounded body before handing
bytes to [receipts](src/domain_notifications/receipts.py). Return HTTP 200
with the exact acceptance bytes only after the provider commits acceptance.
Use a fixed error on failure. Never follow redirects or log frames.

Initialize a separate protected receipt database once per provider. Supply
an admission guard that checks the exact live device or thread assignment
and keeps it stable through the operation. Recheck the current request and
duty independently. Admission runs on replays too. Keep external operations
within the claim lease and the remaining event lifetime.

* `ACCEPTED` records durable provider acceptance. Repeated identical
  requests return the same receipt. Track actual delivery, recipient
  acknowledgment and decisions separately.
* `UNKNOWN` requires owner reconciliation before any new attempt. Return
  it whenever the outcome or a previous writer is uncertain. A timeout
  alone provides no proof of absence.
* `ABSENT` requires proof the previous operation had no effect and can no
  longer complete. Only then may a subsequent attempt use another
  originally eligible, currently verified human device. Never change the
  recipient, purpose, lifetime or hosted assignment on retry.

Reopen the same store after a restart. It keeps hashes of the request and
intent, expires old records on admission and rejects clock rollback.
After storage loss reconcile independent evidence before opening delivery.
