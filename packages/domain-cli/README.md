# Domain CLI

Install the approved `domain-cli` wheel and its locked dependencies in an
isolated Python 3.12 or newer environment on Linux. Provide Minisign
independently. Use `--minisign` with an absolute path if the trusted binary
is outside `/usr/bin`. No System app or administrative repository is needed.

## Inspect the interface

```sh
domain --version
domain --require-version 1 discover
domain config install --help
domain health --help
```

The version flag identifies the command protocol. The wheel has its own
release version. Discovery reports commands installed in this process.
A local integration can supply additional commands at startup and must
authenticate each request. Discovery and descriptor visibility confer no
access rights. Keep owner decisions and authentication in the owner adapter.

## Verify an optional signed publication

Use enrolled SSH access for ordinary operations. Direct readers use the
registered publisher and domain. The CLI never searches for configuration
in the environment, a home directory or a system location.

Obtain the expected domain ID, minimum generation and verification key through
a trusted channel separate from the download. Choose an owned destination
directory without group or other write access. Supply absolute paths.

```sh
domain config install --domain "$DOMAIN" --trust "$KEY" --minimum "$GENERATION" \
  --source "$DOWNLOAD" --output "$CONFIG"
domain config verify --domain "$DOMAIN" --trust "$KEY" --minimum "$GENERATION" \
  --config "$CONFIG"
```

Use the same install operation for a refresh. An identical generation and
content return `changed=false`. Replacements require a strictly newer signed
generation. Verification alone checks the selected copy against independent
trust and the minimum generation. It does not compare two signed downloads.
See [publication verification](../domain-config/README.md). Verification shows
the approved locations and optional System addresses. Handle that output as
domain data. Only isolated test participants should enable `--lab`.

## Inspect a signed health record

Obtain the current object with the publisher's authorized read path. Supply
the registered participant key and the expected envelope lifetime separately.
To additionally require an approved service listing for health, subscriptions
or notifications, supply `--config`, `--trust` and `--minimum` together. Any
failure to verify the selection stops the operation. This check supplements
the record signature and stream checks. Use `--lab` only with that selection.

```sh
domain --require-version 1 health --domain "$DOMAIN" --entity "$ENTITY" \
  --publisher "$PUBLISHER" --lifetime "$LIFETIME" --record "$OBJECT" \
  --after "$LAST_ACCEPTED_SEQUENCE"
```

Start with sequence zero. A consumer that tracks progress saves the returned
sequence only after successful verification. The CLI holds no shared cursor.
A first assessment can be pending (`unknown`). A report can become `stale`
within its valid signed lifetime. See [health policy](../domain-health/README.md).

JSON results on stdout include `version`. For errors read the fixed `error`
and `version` on stderr. Exit 2 covers syntax and incompatible versions.
Exit 1 covers unavailable or refused configuration, missing health service,
storage access failure (`storage_unavailable`) or an invalid, expired or
replayed object (`record_refused`). Neither error updates health.

## Subscribe to changes

Choose an absolute state filename in a dedicated directory owned by this
reader with mode 0700. Keep its parents trusted. Use one file per reader
and publisher stream. Supply the same verified source arguments used above.

```sh
domain monitor --state "$STATE" subscribe --domain "$DOMAIN" --entity "$ENTITY" \
  --publisher "$PUBLISHER" --lifetime "$LIFETIME" \
  --on healthy unhealthy stale storage-unavailable storage-restored record-refused record-restored
domain monitor --state "$STATE" show
domain monitor --state "$STATE" poll --domain "$DOMAIN" --entity "$ENTITY" \
  --publisher "$PUBLISHER" --lifetime "$LIFETIME" --record "$OBJECT"
domain monitor --state "$STATE" next
domain monitor --state "$STATE" ack "$EVENT_ID"
```

Schedule each poll independently. Obtain a fresh snapshot with the current
read grant before polling. On retrieval failure pass a missing path. Reusing
an old local copy would conceal a transport outage. The poll returns the
last accepted sequence, current access, status and queue depth. Inspect
`access` on every successful poll. Inaccessible storage and refused records
have a null status. An invalid state file or mismatched subscription returns
`subscription_refused`. A lost state file requires explicit recovery.

The first observed status counts as a change. Omit `--on` to select every
change. Use `select --on stale healthy` to replace the filter, `select --on`
to pause new events or `select` to resume all changes. Existing events
remain pending. Read `next` until it returns a null event. Acknowledge
each ID only after durable handoff. Retrying the handoff uses the same ID.
Local acknowledgment says nothing about final recipient delivery.

## Inspect an owner notification

Obtain a signed event through your authorized read path. Supply the expected
issuer, subject, user or group audience, registered verification key and
stream sequence independently. Use zero for the first cursor.

```sh
domain --require-version 1 notification --domain "$DOMAIN" --publisher "$PUBLISHER" \
  --issuer "$ISSUER" --subject "$ENTITY" --audience "$AUDIENCE" \
  --record "$OBJECT" --sequence "$SEQUENCE" --after "$LAST_ACCEPTED_SEQUENCE"
```

The command verifies origin, scope, sequence and expiry. It returns event
metadata only. Delivery, approval and cursor persistence remain independent.
See [notification processing](../domain-notifications/README.md).

## Review an owner request

Use an authenticated login at the resource owner. Supply the name of the
installed adapter. An independent installation uses a root-owned socket
directory at `/run/domain-owners`. The embedded System client uses the
read-only mount at `/opt/domain-owners` and checks its signed-in identity.
An owner must explicitly allow that route and independently authenticate
the caller. A requested identity or a notification conveys no approval
rights.

```sh
domain --require-version 1 approvals list --resource "$RESOURCE"
domain --require-version 1 approvals show --resource "$RESOURCE" --id "$ID"
```

Choose an ID from the pending list. Review the complete metadata, terms
and expiry. Treat the separately labeled description as untrusted. Supply
the displayed fingerprint and a UTC deadline in epoch seconds within the
validity window. Choose exactly one response.

```sh
domain approvals approve --resource "$RESOURCE" --id "$ID" --fingerprint "$DIGEST" --until "$UNTIL"
domain approvals deny --resource "$RESOURCE" --id "$ID" --fingerprint "$DIGEST" --until "$UNTIL"
```

The owner records the actual reviewer, group basis, outcome and deadline.
An explicit refusal reports `owner_refused`. A missing, malformed or
interrupted reply reports `owner_unavailable`. Check the owner's current
state before taking another action. The CLI never retries a decision.

## Retrieve a selected archive offline

Use a private encrypted machine under your control. Obtain the correct
version of the encrypted archive through the owner's authorized storage
path. Keep its trusted [archive record](../domain-archive/README.md#independent-record)
and offline age identity in independent custody. Neither can be established
by downloading another file from the same untrusted location.

Use canonical absolute paths and directories owned by the caller with
mode 0700. Keep the archive, record and identity private, regular and
single-linked. Supply trusted age and zstd binaries separately when
they are outside `/usr/bin`. This operation does not need Minisign,
a domain descriptor, a System login, a network or an S3 SDK.

```sh
umask 077
domain --require-version 1 archive verify --source "$SEALED" \
  --record "$RECORD" --identity "$IDENTITY" --age "$AGE" --zstd "$ZSTD"
domain --require-version 1 archive extract --source "$SEALED" \
  --record "$RECORD" --identity "$IDENTITY" --age "$AGE" --zstd "$ZSTD" \
  --output "$NEW_DIRECTORY"
```

Verification checks the encrypted receipt, decryption, expected owner
metadata, inventory and all members. Extraction repeats verification
and publishes the selected tree to a new directory. Success returns
`verified` and `extracted` booleans. Failure returns `archive_refused`
without disclosing member names, paths or tool diagnostics. Keep all
inputs on failure. Repeat with separate custody for nested archives.
These commands grant no permission to replace operational data,
reinstate an identity or delete the original.
