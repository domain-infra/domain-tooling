# Domain tooling

Shared development and administrative tooling for independently operated domains.
This library has no deployment and owns no participant state. The
[development package](packages/domain-devtools/README.md) provides repository contracts,
administrative transport and isolated guest helpers.
The [delegation package](packages/domain-delegation/README.md) provides typed requests and optional grantor enforcement.
The [configuration package](packages/domain-config/README.md) verifies signed discovery independently.
The [records package](packages/domain-records/README.md) publishes and verifies owner records.
The [recovery package](packages/domain-recovery/README.md) reconstructs participant dependencies from signed, encrypted publications and verifies operational snapshots.
The [health package](packages/domain-health/README.md) supports local and signed owner assessments.
The [notifications package](packages/domain-notifications/README.md) separates signed events and recipient delivery.
The [approvals package](packages/domain-approvals/README.md) binds decisions to owner-controlled requests.
The [archive package](packages/domain-archive/README.md) creates and verifies encrypted collections and supports resumable versioned storage.
The [standalone Domain CLI](packages/domain-cli/README.md) verifies configuration and supports signed health subscriptions, event inspection, owner-mediated approval decisions and offline archive retrieval.

## Qualification

Run `mise install`, `mise run setup`, `mise run format` and `mise run ci` in a
trusted clone. The CI task requires locked dependencies, Ruff, strict Pyright
and pytest. See [contributor guidance](AGENTS.md).

Run `mise run test:installed -- --minisign "$MINISIGN"` with a trusted
absolute tool path. The task builds every distribution offline and checks each
in its own clean environment. It tests the optional signing, grantor and
guest dependencies separately, including refusal before any guest files
are created when seed tooling is missing. It also verifies CLI signatures,
owner decisions, delegated operations and recovery after interruption.
Use the locked cache with the Python packages available offline.

Run `mise run test:archive -- --age "$AGE" --keygen "$AGE_KEYGEN" --zstd "$ZSTD"`
with trusted executables and the matching age-plugin-batchpass beside age
to check offline archive retrieval through both
the standalone library and the independently installed CLI.

Run `mise run test:recovery -- --age "$AGE" --keygen "$AGE_KEYGEN" --minisign "$MINISIGN"`
with trusted executables. The independent wheel exercise verifies enrollment,
protected publication, selection changes, dependency order and retirement.

For the installed snapshot exercise, provision an empty disposable restic
repository on a loopback S3 service in an offline guest. Run
`tools/installed_snapshots.py` with isolated Python, the three installed
recovery wheels and a trusted `/opt/snapshot/restic`. Use separate writer
and reader accounts with private home directories, `grant`, `password` and
`scratch` as described in the [recovery guide](packages/domain-recovery/README.md).
The fixture uses bucket `fixture-snapshots` on port 19101, domain `example`
and a subject of 32 ones. Run `create`, revoke the writer, then run `revoked`.
Transfer only the two catalogs and digests to the reader. Run `recover`
with separate read and lock access, `tamper` after damaging disposable
data packs, and `unavailable` after stopping the store.

## Administration from a trusted clone

Use `domain_devtools.administration.Revision.current()` from the repository
root to select a clean commit. Package regular files with `files` and
`read`. A selected revision always reads committed objects. Keep the
deployment payload and authority checks in the owning repository.

Use `Target(alias, ssh_config).invoke` with that revision, a tracked
Python entry point and a JSON payload. Supply accepted success strings
and a map from exact refusal messages to safe categories. The optional
OpenSSH configuration defaults to the invoking user's configuration.
The target needs only SSH and its own Python installation for this step.
The runner does not install dependencies, retry requests, print remote
diagnostics or decide whether to change live state. Reconcile a lost
reply at the target before taking another action.

## Disposable guests

The optional `domain_devtools.guest` module is an administrative tool for
isolated KVM tests. Run `mise x -- uv run --locked --group dev python -m
domain_devtools.guest --help` for its interface. Use an immutable,
signature-verified Ubuntu cloud image and a fresh path on a bounded encrypted
fixture filesystem. The helper verifies the expected digest, creates a QCOW2
overlay and generates disposable keys for the guest only. Keep the seed private.

Use `prepare` once, supervise `run` under the host's resource and time limits
and use `ssh` to test the pinned guest on loopback. There is no default route
or host share. Shut down the guest before removing its identified fixture.

## License

Project code and documentation are available under the [MIT License](LICENSE).
External dependencies retain their own licenses.
