# Release process

Blackwire releases are MySQL-only. Do not publish a dual-source build.

Version 0.2.7 requires schema 21. Back up the database and the previous
executables, apply migrations with the migrator account, and then start the
runtime and panel. Restore the database backup together with the previous
executables if a schema downgrade is needed.

The server rehearsal on Ubuntu 24.04/MySQL 8.4 verified a schema 16 to 21
upgrade, distinct service credentials, incompatible-schema refusal, startup,
revision activation, stale-write rejection, forced-deadlock retry, temporary
database loss, failed-listener retention and full restoration of schema 16
with the original binaries. This is bounded server evidence. Broad client-app
compatibility and WAN performance remain unverified.

Release verification for 0.2.7 passed the workspace suite (1048 tests),
browser-TLS library suite (246 tests), three isolated MySQL upgrade/round-trip
tests, two stock-peer test functions covering Xray and sing-box scenarios,
64 frontend unit tests, the browser/API QA flow and 24 Python benchmark tests.
Formatting, workspace Clippy with warnings denied and the MySQL-only
consistency check passed. The workspace reports 14 ignored tests; the MySQL
and stock-peer tests were run explicitly, while environment-specific Docker
labs and privileged platform tests retain their opt-in requirements.

## Gates

1. Run workspace tests and Black UI QA.
2. Run migration and relational round-trip tests against MySQL 8.4/InnoDB.
3. Test stale writers, deadlocks, automatic rollback reload, failed handover
   last-known-good retention, and temporary database loss.
4. Verify Docker health ordering and distinct runtime, UI, and migrator secrets.
5. Verify systemd credential loading and that services refuse incompatible
   schema versions without migrating them.
6. Confirm the user Copy subscription action still produces Hiddify-compatible
   client content.
7. Reject runtime configuration files, SQLite dependencies/artifacts, MySQL JSON
   columns, generic configuration values, and active file-deployment guidance.

## Packaging

Native packages require an existing MySQL endpoint. Operators provide protected
runtime/UI URLs and explicitly run migrations using the migrator account. The
installer reports legacy JSON/SQLite data and leaves it untouched.

## Recovery

Revision history provides application rollback only. Release notes must remind
operators to use MySQL dumps, storage snapshots, and binlogs for disaster recovery.
