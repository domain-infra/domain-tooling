# Contributing

Install Git and the versions pinned in `mise.toml` on Linux. Read the project README
for additional dependencies and review the tasks before trusting this checkout.
Prepare the locked environment with `mise run setup`. Run `mise run format` on your
changes, then `mise run ci` for formatting checks, lint, strict Pyright and source tests.

Keep examples synthetic and provide a focused regression test with each fix.
Report ordinary reproducible problems in this project’s issue tracker. Use the
maintainer’s private reporting channel for security issues. Omit operational
configuration, private addresses, credentials, logs and personal data.

## Hosted checks

[CI](.github/workflows/ci.yml) runs on pull requests, updates to `main` and manual
runs. The repository job runs `mise run ci` and the isolated installation tests.
Three independent compatibility jobs exercise the current `main` revisions of
[Domain Host](https://github.com/domain-infra/domain-host),
[Domain Platform](https://github.com/domain-infra/domain-platform) and
[Domain Agent Server](https://github.com/domain-infra/domain-agent-server).

To repeat a job locally, install the pinned tools and run
`mise run test:compatibility -- ../domain-host` with a **trusted** consumer
checkout. This executes the consumer's committed CI tasks in a temporary
clone. The job reports its revision, builds wheels from the current Tooling
tree, updates exact top-level Tooling pins in the clone and verifies the new
wheel hashes. Library version constraints and registry dependencies must
remain compatible. Consumer release locks stay untouched. Adopt releases
in separate consumer changes. System qualification runs separately.
