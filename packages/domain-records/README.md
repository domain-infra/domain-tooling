# Domain records

Install this wheel with the compatible domain-config release and Python 3.12
or newer. Use a registered publisher key independent of the storage service.
Callers provide a scoped storage adapter, trusted clock, maximum lifetime and
the last accepted sequence for each domain, subject, category and record name.
Persist the sequence alongside a successful consumption result. An expired,
replayed or unavailable publication cannot establish current readiness.

- Use `update` for a current value and `poll` to read a newer value directly.
  The fixed address avoids a listing grant. A publisher can refresh its own
  expired assessment by advancing its sequence.
- Use `publish` and `retrieve` for a specific immutable version of a current
  value, event or request. Participants choose their own polling schedule,
  retention, expiry and any separate delivery or acknowledgement mechanism.

Implement bounded `read`, create-only `create` and, for updates, conditional
`replace` against the exact observed bytes. Reject conflicts and oversized
responses. Storage failures propagate to the caller. Keep writes scoped to
the authenticated publisher's prefix. Protect data in transit. Encrypt any
confidential payload separately for its intended consumers before publication.
The signature covers the address, sequence, time bounds and payload. Version 1
accepts payloads up to 48 KiB and statements up to 128 KiB. Store larger
artifacts separately and publish a bounded reference with integrity metadata.

The [S3 adapter](src/domain_records/s3.py) accepts an already scoped SDK
client. Its caller owns endpoint selection, authentication, timeout policy
and SDK dependencies. Publishing requires conditional creation and replacement
with the exact object version. Consumers only need a bounded reader. Validate
the chosen provider's conditional operations during integration.
