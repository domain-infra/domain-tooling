# Domain archive

Owners use this Python 3.12+ package to preserve a **selected**, quiescent tree
for independent retrieval. Keep operational snapshots and restoration plans
separate. This package never grants access, publishes records, deletes source
data or expires an archive.

## Inputs and custody

Use verified absolute paths to the admin's age and zstd executables.
Install the wheel and both executables independently of the Domain System.
Only trusted administrators choose the binaries, recipient files, private
identities, root directories and limits. Use offline file-based age custody.
Keep the private identity outside the source and outside the writer's reach.

The owner must fence writers, select valuable content explicitly and exclude
standing credentials and live authorization state. Use private encrypted
storage with exclusive access for the source, work and destination directories
(mode 0700, canonical absolute paths). New outputs must be absent. Keep
private identities and downloaded encrypted files owner-only, single-linked
and regular. Set umask 077. Reserve space for the encrypted object, the
catalog, checksums and the selected cleartext when extracting.

```python
from pathlib import Path
from time import time
from uuid import uuid4

from domain_archive import Description, Tools

tools = Tools(Path("/usr/bin/age"), Path("/usr/bin/zstd"))
info = Description(uuid4(), "repository", "example", int(time()))
pin = tools.create(source, sealed, info, recipients=recipients)
```

Store the **exact** encrypted length and SHA-256 from the returned
`Receipt` through an independent trusted channel. Bind it to the owner's
archive identity, storage location and immutable object version. A new
creation is a different artifact. Keep the original bytes for retries.
A matching checksum alone cannot establish who provided the receipt.

Use a downloaded copy, the trusted receipt and independent custody.
Require the expected metadata and full verification before relying on it.

```python
from domain_archive import Receipt, Refused

pin = Receipt(trusted_size, trusted_sha256)
if tools.verify(download, pin, identity=identity) != expected:
    raise Refused("Unexpected collection")
tools.extract(download, pin, destination, identity=identity)
```

Extraction publishes only the selected tree after checking the receipt,
age authentication, decompression, complete inventory, tar headers, payload
digests and final checksums. On uncertainty preserve the original and
reconcile owner records. Keep any interrupted work private. The owner
must confirm recovery of all required nested objects and decryption
dependencies before retiring any resource. A retention deadline in the
metadata expresses the owner's policy in UTC epoch seconds. The storage
owner enforces expiration separately.

## Independent passphrase

When the owner supplies an archival passphrase, use `Passphrase(path)` in
place of the recipient or identity path for creation and retrieval.
Ordinary path arguments always use age files. Supply the reviewed
`age-plugin-batchpass` beside age in a trusted installation. The passphrase
travels through an inherited descriptor. Only the descriptor number goes
into the child environment. The owner keeps custody outside the selection.

Generate a fresh, high-entropy value independent of operational secrets.
Use a single private file with 32 to 4096 printable ASCII bytes, no
leading or trailing whitespace and no line ending. Use an owner-only
directory. Verify a retrieved copy under independent custody before
retiring any original. Keep the required tools and instructions available
independently of the archived domain.

## Independent record

Keep the expected description and encrypted receipt together in the owner's
verified records. Keep the storage profile, object key, bucket and immutable
version in the same trusted inventory. The storage location can change
without changing the selected content.

```python
from domain_archive import Record

wire = Record(info, pin).encode()
```

Deliver these exact bytes to the recovery operator through an authenticated
independent path. The record itself carries no signature or secret key. Do
not accept an untrusted record bundled with a download. The first JSON line
is the canonical archive metadata. The second has the encrypted `sha256`
and `size`. Both lines are compact, sorted by key and newline terminated.
Keep the entire file private in an owner-only directory, at most 8 KiB.
Use [the CLI](../domain-cli/README.md#retrieve-a-selected-archive-offline)
or the library.

```python
record = Record.read(trusted_record)
tools.extract(
    download, record.receipt, destination, identity=identity, description=record.description
)
```

An unexpected archive UUID, kind, entity identity, creation time or
retention deadline fails before extraction of the first member.

## Versioned storage

Use `domain_archive.s3` with an owner-supplied, preauthorized streaming
S3 client. The package has no SDK dependency. Use a trusted profile with
a fixed endpoint, certificate verification, a versioned bucket, conditional
multipart completion and bounded timeouts. Disable automatic SDK retries for
creation and completion. The caller must bind the client to the same store on
every invocation. Never accept a caller-chosen network endpoint in an
untrusted request. Qualify the service and its permissions before use.

Allocate a new random key for each encrypted object. Persist the profile
name, bucket, key, archive identity and trusted receipt independently.
Keep names and identifying information out of the key. Require scoped
write, head and version read access only for that prefix. Give the recovery
reader only version read access. Use separate owner authority for orphaned
multipart uploads, expiration of all object versions and any deletions.

```python
from secrets import token_hex
from domain_archive.s3 import Target, Version

# Allocate once. Record the target before starting any network operation.
key = "preserved/" + token_hex(24)
target = Target("archives", bucket, key, pin)
target.prepare(state)

# Reconstruct the same target and reuse state after a process restart.
stored = target.upload(client, sealed, state)
# Record stored.version_id with the trusted target before retirement.
```

Use the original binary age output. The envelope prefix check catches
accidental file selection. It cannot prove encryption or correct custody.
The owner must verify the creation receipt and recovery dependencies.
The transport accepts up to 5 TiB of ciphertext in at most 10,000 parts.
Use a streaming SDK that reads bounded chunks. Keep the private SQLite
checkpoint on a local encrypted filesystem with reliable locking and
durable commits. Reserve 16 MiB plus rollback journal space. Require
exclusive ownership of its directory and keep all SQLite sidecars together.
The checkpoint contains the target, upload reference, acknowledged part
tags and phase. It contains no client credentials or archive data.

A retry rechecks the entire encrypted source and can resend the last
unacknowledged part under its original number. An unknown initiation
requires owner reconciliation. After an uncertain completion, retry with
the same checkpoint. Recovery accepts a candidate version only after a
full version-specific read against the trusted receipt. Never infer success
from a tag or a head response. Preserve the source and checkpoint on
`Refused`, including its `Uncertain` subclass. Have the owner reconcile
unresolved cases before starting another upload.

For independent recovery, load the exact trusted location and version.

```python
target = Target("archives", bucket, key, Receipt(trusted_size, trusted_sha256))
version = Version(target, trusted_version_id)
version.download(reader, download)
```

The destination must be new. Complete the decryption, identity and
inventory checks above before relying on the copy. A verified transfer
alone never authorizes removal of the source.

## Format 1

An age envelope holds a zstd-compressed POSIX tar. The first line of
`ARCHIVE.jsonl` carries the version, archive UUID, kind, stable entity
identity, creation time and optional retention deadline. Subsequent lines
list directories and regular files in sorted tree order with their relative
paths, normalized modes, lengths and SHA-256 values. Directories have
a null digest. `RESTORE.txt` gives offline instructions. `payload/`
holds the selected tree and `SHA256SUMS` covers the catalog, guide and
all regular files. Preserve empty directories and the owner execute bit.
Ownership, ACLs, extended attributes and other host state are outside this
format. Use a deliberate owner export for any required application metadata.

The writer reads twice and compares inventories and digests. Links, special
files, device crossings, unsafe paths and duplicate entries are refused.
Defaults allow 250,000 entries, 4 TiB of payload and 64 MiB of catalog.
Supply explicit positive `Limits` for a different owner budget. Relative
names are limited to 64 levels, 4,096 UTF-8 bytes, 255 per component.
The package uses bounded buffers and an on-disk catalog. Budget independent
storage and quotas for each nested extraction.

### Recovery without the package

First authenticate the exact encrypted copy against independent custody.
For **trusted** collections only, inspect with ordinary tools, then unpack
under an empty, private directory on encrypted storage as an unprivileged user.
Check all exit statuses. Avoid publishing names or output. For untrusted
inputs use the strict package reader. A failed command invalidates the
entire partial result.

```bash
set -euo pipefail
umask 077
test "$(stat -c %s "$ARCHIVE")" = "$SIZE"
test "$(sha256sum <"$ARCHIVE" | cut -c1-64)" = "$DIGEST"
mkdir -m 700 "$EMPTY"
age -d -i "$IDENTITY" "$ARCHIVE" | zstd -dc | tar --no-same-owner -C "$EMPTY" -xf -
(cd "$EMPTY" && sha256sum --status -c SHA256SUMS)
```

Repeat with each nested archive's corresponding receipt and recovery
identity. Keep decryption dependencies available after the original domain
has gone away.

## Qualification

Run `mise run ci` at the workspace root and `mise run test:archive --
--age "$AGE" --keygen "$AGE_KEYGEN" --zstd "$ZSTD"` with trusted absolute
paths. The second task installs the archive wheel alone and the CLI in a
separate environment. It uses two disposable identities, checks the CLI
and verifies interoperability with ordinary tar and sha256sum.
