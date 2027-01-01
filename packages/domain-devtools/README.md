# Domain development tools

Reusable Python test contracts, isolated guest support and administrative
transport for repositories that opt into these helpers. Install the
versioned wheel independently. Use `domain-devtools[guest]` for seed preparation.
The host supplies QEMU, KVM, qemu-img and OpenSSH.

## Repository checks

Use `check_repository(root, "domain")` for the domain and the corresponding
`"host"`, `"app"` or `"library"` role elsewhere. All repositories need
locked source checks. Deployable repositories also need preflight, deploy
and live tasks. Only hosts and domains bootstrap. The domain additionally
provides enrollment, archival, retirement and recovery operations.

List any further owner responsibilities in `operations`. For example, an
app with snapshots can use the following in its source tests.

```python
from domain_devtools.repository import check_repository

check_repository(root, "app", operations=("backup", "snapshots", "restore"))
```

Use paths relative to `mise-tasks`, with slashes for namespaces. The
contract accepts a task file or a directory with a `default` task.
An empty directory fails the check. Keep each executable task's Mise
description alongside its implementation.

## Delegated operations

Use `domain_devtools.delegation.check_delegation` in a disposable owner
test. Supply a valid canonical version 1 request, a callback that returns
true only on explicit rejection and a callback that counts effects.
The contract changes the envelope, caller, generation, revision, terms
and framing. Every altered request must be rejected before any effect.
Verify the unmodified request independently. Keep the test fixture away
from operational authorities.

## Delegated component operations

Run `components.scope` at the authority handling review, merge,
qualification or deployment. Use the protected repository, current
baseline, exact proposed commit and installed component declarations.
Read the declarations independently of the candidate. Declare every
shared source, tool and credential reference as an input of each consumer.
Use `requires` for dependencies between components. Inputs are literal
repository paths. A path with no assigned consumer affects every component.
Moving a file affects consumers of both its former and current path.

Keep the resulting scope with the operation under the owner's control.
Call `components.execute` in the same serialized section as the effect.
Recompute the scope from current trusted state and load the authenticated
actor's current component grants for that exact operation. An earlier
review gives no merge, qualification or deployment privileges. Check the
combined set of selected and affected components even for a narrow
deployment. An unchanged deployment still requires the selected scope.
Default deployment covers all declared components.

The owner controls all three callbacks and the credential used for the
effect. Keep delegated users away from direct protected writes. Apply
conditional updates to mutable targets and reconcile partial results
against the live targets. Do not run candidate tooling with the owner's
credentials or treat a locally computed scope as a grant.

## Component placement

Use `placement.reconcile` for deployments spanning operational resources
and a System publisher. Supply the same `Revision.current()` to both
components. Each callback receives the revision and one action. Return
`ready` for preflight, `activated` or `unchanged` for deploy and `healthy`
for live verification. Raise on failure. Check `report.success` and print
`report.summary()` even when deployment stops partway through.

The default scope preflights both targets, then deploys the operational
component before publishing its interface. Use `operational` or
`administrative` for an explicit scope. Verify both placements after
interruption. An unverified outcome requires live inspection.

For the administrative callback, use `Publisher.operate` with the enrolled
owner and generation UUIDs and a System SSH target for the authorized
deployer. Commit an `administrative/__main__.py` and only its Python
modules under that directory. The archive is limited to 95 KiB, includes
a generated `release.json` and runs under the publisher's UID with the
authority and generation as its two arguments. Use the installed shared
libraries. Keep credentials and variable state outside the program.
Signal systemd readiness after the publisher is listening.

A changed release requires the previous program's SHA-256 in `previous`.
Compute it from `Publisher.artifact` at the known prior revision and
enrollment. Initial installation expects no prior release. Repeating a
successful deployment checks live state before reporting it unchanged.
