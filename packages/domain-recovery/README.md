# Domain recovery

Install `domain-recovery` on Python 3.12 or newer. It requires only
`domain-config` and `domain-records`. Supply trusted executable paths for
age and Minisign, storage access, a verified domain descriptor, registered
publisher keys, a trusted clock and independent selection policy. No
running domain service or shared repository checkout is required.

Use distinct deployment subjects for hosts, apps and stateful domain
components. The `component` role carries the same authenticated release,
dependency and artifact fields as a hosted app. A consumer must verify
the registered role and its deployment requirements before restoration.

## Deployed repository

From a trusted, complete, clean administrative clone call
`domain_recovery.repository.preserve(root, bundle, commit, limit=bytes)`.
Give it the actual deployed commit, an absent output path under a private
0700 directory outside the repository, and an owner-selected size bound.
Reserve a bounded filesystem for temporary work and a full independent
checkout. The bound applies to the Git bundle. The operation verifies
the selected history with an empty object database before publishing
the private bundle and returning its SHA256 digest. A shallow clone,
replacement objects, external object database or a selected tree
containing submodules cannot provide an independent release.

Protect this bundle and digest before making a recovery publication.
The bundle itself is plaintext. Protect the whole repository history it
contains. Store the transport object's own size and digest in the
participant record. Obtain the selected bundle from authenticated
storage into private staging and use
`checkout(bundle, destination, commit, digest=sha256, limit=bytes)`.
Pass the verified plaintext digest and the approved deployed commit.
Use trusted tools and exclusive private directories. A successful fresh
checkout has detached HEAD, no remotes and no inherited Git configuration.
Preserve external dependencies separately, including any external file
objects. Complete archival mirrors with other branch and tag histories
belong to the retirement procedure.

## Participant publication

Each participating host or app owns its deployed revision and dependencies.
After deployment, backup and relevant credential changes, publish a new
`Deployment`. Use its stable subject ID. Identify the exact Git commit,
preserved repository bundle, required artifacts, and an immutable snapshot
catalog when applicable. List the stable IDs of direct recovery dependencies
in sorted order. Include only the private initiation material necessary for
recovery. Larger inputs belong in separately protected objects.

```python
channel = Channel(domain, subject, registered_verifier, lifetime)
pin = channel.publish(
    writer,
    signer,
    age,
    recovery_recipient,
    deployment,
    previous=last_sequence,
    now=now,
)
channel.verify(reader, pin, now=now)
```

Use the public age recipient from verified recovery configuration.
The whole publication body is encrypted before signing. The storage
service can see the owner address, record size, sequence and time bounds.
Only the authorized participant writes its fixed current record. Give it
readback access to that key. The domain recovery reader needs only
GetObject for selected keys and separate custody of the age identity.
Use the conditional S3 adapter from domain-records or an equivalent
bounded storage implementation. The package does not acquire credentials.

Serialize writes. Start at sequence zero and retain the returned pin
durably. After an uncertain write, reconcile the signed current record and
the owner's deployment state before continuing. Never infer success from
a timeout. Live readiness must check the pin and preservation of the
referenced data. Test decryption separately with recovery custody.
Set expiry and refresh cadence to cover the recovery objective. Expired
records fail closed. Publish `Retired()` before withdrawing authority.
Keep an independently verified retirement decision before removing the
record. Do not reuse the ID.

## Domain selection and reconstruction

Select the complete map of trusted subject IDs to channels independently.
Enrollment provides authorization. An object list cannot establish
inventory completeness. Use `inspect_inventory` for assessment, retain the
last accepted inventory privately and pass it as `prior` to check continuity.
Review and keep its checkpoint independently of storage. Only an authorized
whole selection should be used for reconstruction.

```python
inventory = reconstruct(
    domain,
    channels,
    reader,
    age,
    identity,
    now=now,
    expected=approved_checkpoint,
)
for subject, deployment in inventory.order():
    prepare_verified_inputs(subject, deployment)
```

Reconstruction checks the exact selection and excludes retired participants.
An accepted retirement can be carried forward after its channel is removed.
A missing active record, unavailable dependency, cycle, mixed selection,
expired record, wrong identity or rollback requires owner reconciliation.
To recover after newer publications, verify and approve the newer selection.
Keep the trusted roster and checkpoint together. Retain any prior retirement
evidence used to calculate that checkpoint.

Store names resolve through independent owner policy. Keys identify objects
within that store. Never interpret a publication as a URL, executable
command or local path. Verify each preserved input with
`artifact.verify(stream, limit=owner_limit)` in private staging before use.
The owner must authorize stores, placements and dependencies, verify Git
history against the selected revision, validate catalog contents, and
perform the appropriate bootstrap, deployment, restoration and live checks.
Recheck the selection before acting if publication may have advanced.
The library does not execute participant code.

The canonical plaintext is limited to 30 KiB including encoded access
material, with at most 16 KiB of access bytes, 128 dependencies and
128 extra artifact references per deployment. Use a pinned manifest for
larger collections. An inventory contains up to 1,024 subject IDs.

## Operational snapshots

Use `domain_recovery.restic.Repository` with an independently verified restic
executable. Provision the repository separately at
`s3:https://<endpoint>/<bucket>/<domain>/<subject>` with path-style access.
Keep a dedicated bucket per authority where listing cannot be scoped.
Provision a private credentials directory with `access-key` and `secret-key`
and a separate repository password file containing at least 32 printable
non-space ASCII characters. Use randomly generated secrets and keep recovery
custody independent of the running owner. Use 0600 single-link files in
0700 directories. Use absolute real paths. Restrict the recovery reader
to listing, reading and the repository lock operations. Reserve pruning,
retention and access rotation for the responsible owner.

Fence all writers and export a consistent, nonempty private directory.
Keep credentials, scratch, executables and unrelated mounts outside it.
Provide a bounded private scratch directory and a timeout in seconds per
command. Run one operation at a time. Keep the catalog below 8,192
snapshots and 4 MiB of canonical metadata.

```python
snapshot, catalog = repository.backup(export, deployed_revision)
wire = catalog.encode()
```

Preserve the immutable catalog and pin its `Artifact` in the protected
deployment publication before declaring the backup ready. A timeout or
interruption can leave remote state, locks or local staging behind.
Reconcile the repository and approved publication before another operation.
The library never initializes or prunes storage.

After independently verifying the catalog artifact, use
`Catalog.parse(wire)` from `domain_recovery.snapshots`. Pass that catalog to
`repository.restore(catalog, destination, identifier)` with a full snapshot
ID or omit the ID for the unique newest snapshot. A changed repository
selection requires fresh approval. Restore into a new directory under an
exclusive private parent with space for the full payload. The verified
export becomes available only after a second catalog check. Treat restored
content as untrusted until the owner validates its structure, consistency
and revision. Activation and readiness are separate owner operations.

## Owner maintenance programs

Use `domain_recovery.operations.provisioned(root)` from the owning host
account before entering subordinate namespaces. The private root contains
`scratch`, `grant/access-key`, `grant/secret-key`, `password` and
`storage.toml`. The configuration file holds the verified `domain` and
`subject`, `endpoint`, `bucket`, pinned `restic_sha256`, boolean `lab` and
integer `timeout` in seconds. The default executable is
`/usr/local/bin/restic`. Secure the executable and ancestors under root.
Keep independent authority for the expected storage location and digest.

Build a versioned program with `domain_recovery.maintenance.program(entries)`.
Supply the committed owner files including `__main__.py` as bytes. The
three installed recovery distributions are included automatically. Use
the identical program under isolated Python for autonomous jobs and with
`maintenance.operate` for administrative SSH. The caller verifies the
revision, deployment, application state and permitted actions.

The remote program accepts `backup` with optional `--drain`, `snapshots`
or `restore` with an optional full ID. Return only the canonical catalog
for backup or listing. Restore consumes the approved catalog on stdin and
returns only the selected ID in ASCII after verification. Use a nonzero
exit on failure. The caller must reconcile uncertain outcomes. The transport
bounds execution at two hours and never retries. By default it discards
diagnostics. A trusted owner may pass a tuple of fixed printable ASCII
messages to `operate` as `refusals`. Each must be 1 to 160 characters.
Only exit 1 with empty stdout and exactly one matching line ending in LF
on stderr raises `domain_recovery.process.Refused` with the local message.
Treat other failures or mixed responses as unconfirmed. Storage commands
always discard diagnostics.
Keep an independent digest of each accepted catalog. Installing or
activating restored data requires separate owner checks.
