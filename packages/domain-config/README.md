# Domain configuration

Use this package to check an optional signed publication independently.
Ordinary SSH access uses enrolled trust. Record readers can use an enrolled
publisher directly. Neither requires a shared file or environment setting.
Install the wheel with Python 3.12 or newer on Linux. Supply a trusted absolute
path to Minisign and a public key obtained independently of the publication.
The descriptor grants no access. Store credentials separately.

Use `Descriptor.body()` for deterministic version 1 TOML. Set a positive,
increasing generation for each change. `sign` adds the detached signature
as a final comment so a single object can be retained atomically. Use
`Trust.verify` before consuming any downloaded bytes. Parsing alone does
not check authorship. A trusted minimum generation fences stale downloads.

Select an absolute path explicitly and call `trust.verify(read(path))`
with the independent key, domain and approved minimum generation. A missing,
stale or invalid selection fails closed. Only the distribution
owner can refresh a retained copy with `retain`. Preserve the verified
copy on failures. Review key rotation out of band before changing trust.

Storage locations use HTTPS and simple bucket names. Only an explicitly
selected isolated lab profile accepts HTTP on numeric IPv4 loopback.
System addresses and individual services are optional. Inspect the current
interface and authorization independently before dispatch.

## Enrollment

Use a stable opaque subject ID, a separately authenticated Minisign public key
and an age recipient approved by the domain owner. Retain the subject when a
display name changes. A reused name gets a new ID and separate authorization.
Keep both signers and their absolute tool paths under administrative control.

1. The participant signs a fresh `Binding.request` for the exact domain,
   subject, recipient and sorted grants. Keep the outstanding request locally.
2. The owner uses its own binding and registered verifier to authenticate
   the request. Reject a consumed request digest, then reserve that digest
   durably under the owner's lock before issuing any access. An authenticated
   request alone grants nothing.
3. The owner provisions the scoped credential and calls `approve` with a
   strictly increasing serial. The outer signature covers the request digest
   and ciphertext. The recipient and serial are bound to this exchange.
4. The participant checks the owner signature and calls `apply` with its
   outstanding request and highest accepted serial. Atomically install the
   returned credential and serial in protected storage and consume the request.

The request window is 900 seconds. The storage provider enforces the binding
lifetime and revocation. A new credential may rotate independently of the
subject. Preserve consumed digests and serials through recovery. Keep enrollment
material outside Git and command arguments. Pass only protected key paths and
public identities to the trusted tools. Owners manage authorization, recovery,
reconciliation of interrupted issuance and deletion of revoked credentials.

## SSH enrollment values

Use `domain_config.ssh.public_key` for a single canonical Ed25519 public
record without options or comments. Use `Destination.parse(address, port)`
for a numeric IPv4 or IPv6 address and an integer port. These functions
validate representation only. Authenticate the enrollment separately.
The consuming owner selects the destination, account, key and lifetime.
The client controls local files and OpenSSH invocation.
