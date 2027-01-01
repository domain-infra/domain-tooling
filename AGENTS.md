# Contributing

Install Git and the versions pinned in `mise.toml` on Linux. Read the project README
for additional dependencies and review the tasks before trusting this checkout.
Prepare the locked environment with `mise run setup`. Run `mise run format` on your
changes, then `mise run ci` for formatting checks, lint, strict Pyright and source tests.

Keep examples synthetic and provide a focused regression test with each fix.
Report ordinary reproducible problems in this project’s issue tracker. Use the
maintainer’s private reporting channel for security issues. Omit operational
configuration, private addresses, credentials, logs and personal data.
