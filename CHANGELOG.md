# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

Author: Romain G.

## [Unreleased]

### Added

- Cargo workspace of layered crates (`types`, `crypto`, `vfs`, `store` and the `tabellarius` binary) whose dependency edges, `unsafe` policy and commit scopes are checked by the test suite against `layers.toml` and the architecture; `unsafe` code lives only in `vfs`, each site listed in its register.
- Dependency policy: permissive licenses only, `ring`, OpenSSL and RustCrypto ciphers banned, one `aws-lc-sys`, SQLite reachable only from the store crates, exact pins for the crates the architecture lists, every action pinned to a commit and every image to a digest, and copied code recorded with its provenance in `THIRD_PARTY.md`.
- One gate, `sh scripts/check.sh`, running every CI tier in the same Docker image locally and in GitHub Actions: build, format, clippy, rustdoc, tests, `cargo deny`, `typos`, a text-hygiene check and a fuzz smoke on each change; Miri, the forced-kill loop, long fuzzing and coverage nightly; the power cuts and the release build by hand; `cargo audit` daily. An end-to-end harness in Docker (ACME test CA, peer MTA, signed DNS zone behind a validating resolver) runs its smoke test nightly and always removes its containers and volumes.
- Encryption at rest keyed by a Master key loaded only from a systemd credential: server and account keys exist on disk only wrapped under it, and the working keys derived from them are opaque handles that are never printed or copied and are erased when dropped.
- Sealed blobs and records: a self-describing header and authenticated 64 KiB chunks, so a removed, reordered, truncated, spliced or moved chunk or blob is refused instead of read.
- Every database page and WAL frame encrypted by Tabellarius's own SQLite VFS with AES-256-GCM-SIV, so database contents never reach the disk in clear.
- An exclusively locked data directory, readable only by the service user, holding a server database, a queue database and one database per account opened on first use.
- Every change written as a typed operation through the single writer of its database and recorded in an operation log; a store holding an operation this build does not know is refused with every file unchanged, and the binary maps that refusal to exit status 65 so systemd will not restart into it.
- Operation log retention bounded by the last verified backup and the slowest consumer, with alerts when the log grows or a consumer lags, and replay of a recorded log onto an empty database proven to rebuild an identical store on every change.
- Blobs written and synced before the commit that names them, and blobs no row names collected after a 24-hour grace, so a crash never leaves a message without its body.
- Flows spanning two databases recorded as intents and completed at the next start after a crash, each follow-up applied exactly once.
- Rotation of server and account key generations before a page key reaches its seal limit, retirement of a generation once no page or blob uses it (account blobs re-sealed in place), and re-wrapping of every key under a new Master key generation, while the stores stay open.
- One maintenance entry point for the server's periodic tick, doing bounded work per call (journal commits, retention, blob collection, intent retries and pruning, idle account close, key rotation and re-seal) and reporting each failed step; wall-clock jumps are bounded and reported, so a clock set far ahead and back cannot replay a completed flow.
- Contribution checks: a DCO sign-off check on every pull request and push to `main`, code owners for the policy files, weekly grouped Dependabot updates with a cooldown, and fuzz targets for every parser of on-disk or untrusted bytes, including seal-then-open targets that reach the code after decryption.
- Stale copy detection: each database records the others' progress, so a database or WAL put back from an older copy is refused at open (`StaleCopy`); restores go through a restore epoch, and an operator can deliberately accept a stale or lost database (`Store::open_accepting`). The limits are stated in `docs/security/threat-model.md`.
- A build carrying a test-only feature (fault injection, test seams) refuses to start.
- A lifecycle registry, checked at every start, that gives every table and file kind its personal-data category, retention and deletion path.
- Crash and power-loss tests: a nightly loop of forced kills during mixed writes, part of it on a nearly full tmpfs or ext4 volume and part of it with torn page and WAL writes, and release-tier power cuts through LazyFS, each checking that no acknowledged write is lost and every database passes its integrity check.
- `tabellarius serve`, the server process: it reads a small bootstrap file (`/etc/tabellarius/tabellarius.toml`), refuses to run as root, opens the store, and tells systemd it is ready only once everything is open. The watchdog is answered only while every database writer responds, a writer that dies ends the process with a non-zero status, and SIGTERM or SIGINT drains connections and commits in flight within 1.5 seconds unless set otherwise. No mail protocol is served yet: a listener for one is refused in the log.
- `tabellarius admin status`, which shows the version, uptime, databases, open intents and internal failures of the running server through a local Unix socket that answers root and the service user only.
- Settings: `tabellarius admin config list`, `get` and `set` show and change the settings of the running server. A change is checked against the type and bounds of the setting, applies at once or, where the setting says so, at the next start, and survives a restart; a stored value a later version refuses falls back to the safe default and is logged. The first setting is `server.drain_deadline`, how long a stop may take (1.5 seconds unless set, from 1 to 30 seconds).
- An audit log: every change of a setting is recorded with who made it, why (`--reason`), when, and the old and new value, in the same transaction as the change. Entries are chained by a MAC under the server data key and name accounts by pseudonym only; `tabellarius admin audit verify` checks the whole chain, names the first entry altered or missing, and exits with status 3 when there is one, so a script tells an altered log from a server it cannot reach. When the end of the log was altered, the server says so at its start and refuses the changes it cannot record, telling the caller to run that command. What the chain cannot show is stated in `docs/security/threat-model.md`.
- Structured logs on standard error for the journal, in which peers, accounts and addresses appear only as pseudonyms that change every day, and the message of a panic never appears.
- The verdicts of six spikes under `spikes/`: SQLite with FTS5 as the storage engine, the page cipher, TLS with post-quantum key exchange, the idle memory budget (81.7 MiB measured), IMAP shared-flag semantics and mail authentication.
