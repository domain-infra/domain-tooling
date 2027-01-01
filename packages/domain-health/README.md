# Domain health

Publish owner assessments and derive health from independently readable
records. Python 3.12 or newer on Linux needs only the standard library.
See [contributor guidance](../../AGENTS.md) and the [pytest contracts](src/domain_health/contracts.py).

## Publish

Assign one entity UUID and one protected object to each participating
deployment target. The owner chooses the cadence, allowed delay, diagnostic
categories and live check. Provide UTC seconds from a trusted clock.
Use the full source revision and a new deployment timestamp on every
activation, including rollbacks. Retain the same policy on a deploy retry.

```python
from time import time

from domain_health import Directory, Policy, Status, assess, deploy, publish


def activate(path, entity, revision, activated_at):
    store = Directory(path)
    policy = Policy(entity, revision, activated_at, cadence=300, delay=60)
    deploy(store, policy, now=int(time()))
    return policy


def report(path, policy, live_check):
    def probe():
        if live_check():
            return Status.HEALTHY, "ready"
        return Status.UNHEALTHY, "check-failed"

    sample = assess(probe, now=int(time()))
    publish(Directory(path), policy, sample, now=int(time()))
```

Install the policy with the scheduled job. Never adopt a different deployment's
policy on a retry. The live check may also return a reduced-service result
through a probe returning `Status.DEGRADED`. Use fixed lowercase diagnostic
categories with hyphens. Never construct them from request data or exception
messages. A raised check produces `unhealthy` with `assessment-failed`.
Report publication failure separately to the owner.

## Interpret

Use `effective(retrieve(reader, entity), now=utc_seconds)`. The wire format
is canonical version 1 JSON of at most 2048 bytes. A record includes the entity,
deployment, revision, cadence, delay and latest assessment if available.
Only recent reports yield healthy, degraded or unhealthy. The deadline
includes the assessment time plus cadence and delay. The first report is due
one such interval after deployment. The next second without a report is
stale. A missing policy, an assessment from the future or a pending first
report gives unknown.

A missing storage root, access failure or busy writer raises `Unavailable`.
A missing object in an accessible store yields no record. An invalid record,
foreign entity or unsupported encoding raises `InvalidRecord`. Keep these
conditions distinct from a failing service. A `Conflict` requires a fresh
read. Never let delayed jobs change a newer deployment or replace a more
recent observation. After an ambiguous write failure, retry the identical
observation or read back its committed state.

## Storage

The [reader and publisher interfaces](src/domain_health/storage.py) support
independent access to one object. Implement atomic conditional replacement
against the exact prior bytes. Readers need no write capability. A reader
must be able to distinguish confirmed absence from inaccessible storage.

The [POSIX adapter](src/domain_health/directory.py) uses a dedicated directory
under trusted parents. Provision it outside the publisher's runtime, with
an absolute path, owner-only write access, a monitor group, setgid mode
2750 and read-only monitor mounts. Provide directory locks, atomic rename
and durable file and directory sync. A missing mount must leave the directory
absent. Preserve underlying access controls. Parsing alone gives no proof
of authorship.

## Verify

Run `mise install`, `mise run setup` and `mise run ci` in a trusted clone.
The source check requires Ruff, strict Pyright, shared repository checks
and pytest. In consumer tests, use `check_publication` to observe an existing
deployment. Run `check_store` only on an empty, disposable object. It writes
synthetic policy and observations, verifies reader visibility and checks
that stale conditional writes fail.

## Signed current assessments

Install the `signed` extra to use `domain_health.signed.Channel` with the
shared records package. The core library still uses only the standard
library. The channel binds the stable entity UUID to the publisher's
authenticated key and its current health object. Use the same retention
period for publisher and readers. Choose a lifetime long enough for a
reader to diagnose a missed reporting deadline before the envelope expires.

Call `send` with the previous sequence and a policy or assessment. Use
`receive` with a read-only store and the last accepted sequence. Preserve
a verified observation and recompute its effective status as time advances.
A missed reporting deadline makes the observation stale. A storage outage
does not establish a new service failure. Reject expired or replayed bytes
before using their contents.

## Independent subscriptions

The signed extra includes [Subscription](src/domain_health/monitor.py).
Give each observer a private file in a trusted directory with mode 0700.
Creation binds the stream, registered public key bytes and envelope lifetime.
Provision a new subscription for a changed identity or key. Guard the key,
tool path and state directory against changes during observation.

Pass a bounded, authorized `domain_records.Reader` to `poll` and map transport
failures to `OSError` or `Unavailable`. Each call verifies the current object
and recomputes status with the supplied clock. An unchanged authenticated
object can become stale. An expired signature envelope yields a refusal.
Lower sequences, conflicting reissues, earlier assessments and backward
clocks cannot advance accepted state. The consumer keeps the last verified
health across transport or record failures and reports those failures
separately. Observe authorization on every read and again before delivery.

Local transactions commit changes and their selected events together.
The queue holds minimal observations until explicit acknowledgment. A full
or inaccessible database blocks progress. Restore access and drain existing
events before retrying. Keep downstream operations idempotent by event ID.
See the [CLI example](../domain-cli/README.md#subscribe-to-changes).
