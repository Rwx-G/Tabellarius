# Epic 1 Context: Verified workspace and encrypted store

<!-- Compiled from planning artifacts. Edit freely. Regenerate with compile-epic-context if planning docs change. -->

## Goal

Lay the foundation every later epic builds on: a greenfield Cargo workspace whose CI mechanically enforces the crate layer allow-list, the unsafe policy, forbidden constructors, license and crypto bans and the PR, nightly and release test tiers; six spikes (S1 to S6) that settle storage engine, page cipher, TLS build, idle memory, IMAP interop and mail-auth/mail-parser behavior, each with a recorded verdict; and an encrypted, crash-safe store (key hierarchy, sealed blobs, encrypted pages, single writer per store, typed and replayable op log, lifecycle registry, durable blob writes, cross-store intents). It delivers FR-60 (encryption at rest) and the reliability guarantees (no acknowledged write lost, replay rebuilds state) that the inbound, IMAP and later epics depend on.

## Stories

- Story 1.1: Scaffold the Cargo workspace with an enforced layer allow-list
- Story 1.2: Gate dependencies, licenses and CI tiers with recorded provenance
- Story 1.3: Spike S3, TLS build and post-quantum interoperability
- Story 1.4: Spike S2, page encryption
- Story 1.5: Spike S1, storage bake-off with encryption on
- Story 1.6: Spike S4, idle memory skeleton and budget table
- Story 1.7: Derive every working key from a KEK-wrapped DEK hierarchy
- Story 1.8: Seal blobs and encrypted items with self-describing headers
- Story 1.9: Encrypt every database page in the `vfs` crate
- Story 1.10: Open encrypted stores in an exclusively locked data directory
- Story 1.11: Commit typed operations through one writer per store
- Story 1.12: Apply multi-family batches with derived rows atomically
- Story 1.13: Register the lifecycle of every table, file kind and log stream
- Story 1.14: Retain the op log and prove replay rebuilds every store
- Story 1.15: Write blobs durably before the commit and collect them safely
- Story 1.16: Complete cross-store flows through registered intents
- Story 1.17: Spike S5, IMAP interoperability on shared flags
- Story 1.18: Spike S6, mail-auth and mail-parser checks
- Story 1.19: Rotate keys and maintain the store without an operator
- Story 1.20: Detect stale database copies and close the durability gaps
- Story 1.21: Harden CI with fuzzing, coverage, hygiene and dependency updates

## Requirements & Constraints

- **Encryption at rest:** every message body, attachment, mail metadata, the search index and every stored secret is encrypted with 256-bit symmetric keys per account wrapped by the Master key. Every encrypted item records algorithm, format version and key generation so keys rotate and algorithms migrate in the background without downtime. Stored identifiers must not reveal whether a given content exists. Any future asymmetric wrapping is hybrid ML-KEM plus X25519. If encryption cannot meet the memory and latency targets, the fallback is an owner decision, never a silent default.
- **Resource targets the spikes measure:** idle anonymous memory under 256 MB on the reference load (50 accounts of 10,000 to 50,000 messages, median 75 KB); peak under 1 GB importing a 100,000-message, 10 GB account; idle CPU under 2 percent of one core; on a 50,000-message account, p99 incremental resync under 50 ms and full-text search under 200 ms warm, 500 ms cold.
- **Crash consistency and durability:** no acknowledged write lost and no store corrupted over 1,000 forced kills (including full disk); every acknowledged write survives power loss; recovery time on a 5 GB account is measured.
- **Replication-ready:** every committed change is an ordered, deterministic op logged in the same transaction; replaying the log onto an empty store must reproduce the op-logged state.
- **Containment:** a failing op or task never takes down the process; failures are counted.
- **Memory safety:** no `unsafe` outside `vfs`, and there only reviewed and registered.
- **Retention:** every table, file kind and log stream declares its personal-data category, retention and deletion path, with the documented defaults.
- **Supply chain:** permissive licenses only (no MPL-2.0 exception yet, AGPL/GPL refused), no git or unknown registries, `--locked` builds, hash-pinned CI actions, daily `cargo audit`, copied code and forks recorded with provenance.
- **Platform:** Linux x86_64; development and every test run in Docker on a Windows host.

## Technical Decisions

- **Layers (AD-2):** L0 `types`, L1 pure codecs, L2 services, L3 front-ends, L4 apps, L5 binary. `layers.toml` is the exhaustive allow-list checked against `cargo metadata`; no L3-to-L3 edges, no upward edges, no cycles. L1 crates have no I/O, Tokio, clock or randomness. Crates live in `crates/<name>` as `tabellarius-<name>`; forks in `third_party/<name>-tab`. `migrate` is the only L4 table owner.
- **Gates:** `#![forbid(unsafe_code)]` everywhere except `vfs` (`deny` with local, registered `allow`s, Miri in nightly). `clippy::disallowed_methods` bans `SystemTime::now`/`Instant::now` outside `types::Clock`, rustls config builders outside `tls`, HTTP clients outside `fetch`/`acme`/CLI socket client, resolver constructors outside `dns`. `deny.toml` bans `ring`, `openssl`, `openssl-sys`, allows one `aws-lc-sys` version, wraps `rusqlite`/`libsqlite3-sys` to `store` and `vfs` and argon2/RustCrypto hash verifiers to `auth`. Exact `=` pins for `mail-parser`, `mail-builder`, `mail-auth`, `imap-codec`, `imap-types`, `postcard` (`=1.2.0`).
- **Stack:** Rust 1.100.1, edition 2024; release profile `lto = "fat"`, `codegen-units = 1`, `panic = "unwind"`; aws-lc-rs 1.19.0 as sole crypto provider; rustls 0.23.48; rusqlite 0.43.0 bundled with FTS5; tokio 1.54.1; `thiserror` per crate, no `anyhow` in libraries.
- **One process (AD-1):** one multi-thread Tokio runtime (`min(cores, 4)` workers, 16 blocking threads, 2 concurrent hashes, amended by S4). All SQLite, fsync and blob I/O on the store's bounded blocking pool.
- **Key hierarchy (AD-9, AD-10):** KEK generations come only from a systemd encrypted credential (`$CREDENTIALS_DIRECTORY`); KEK wraps a server DEK (in `server.keys` only, never in the keyring), per-account DEK generations and a `shadow/` DEK (in the `global.db` keyring). Working keys are HKDF-SHA-256 from a DEK with a label from a closed list in `crypto`, never from the KEK, so KEK rotation only re-wraps. Callers get opaque handles: no bytes, no `Debug`, zeroize on drop. Blob-id key is random, per account, never rotates. Server lookup key is random, in `server.keys`, never rotated.
- **Items:** blobs sealed in 64 KiB AES-256-GCM chunks, chunk index and final flag as associated data, cross-blob splicing must fail; blob id is HMAC-SHA-256 of plaintext under the blob-id key, lowercase base32, stable across re-seal.
- **Pages:** `vfs` encrypts every page through aws-lc-rs (S2 fixes nonce scheme and reserved bytes), implements WAL shared memory, `SQLITE_TEMP_STORE=3`. Background sweep re-seals pages after DEK rotation.
- **Store layout (AD-4):** `/var/lib/tabellarius/` holds `.lock`, `server.keys`, `global.db`, `queue.db`, `queue/blobs/`, `accounts/<id>/account.db` and `blobs/ab/cd/<blob-id>`, `shadow/`, `spool/`. Each table has exactly one owning crate. Per-account handles open lazily and close after 5 idle minutes.
- **Single writer (AD-3, AD-5):** one writer task and one write connection (`synchronous = FULL`, WAL) per database plus a small read pool. Ops implement `OpFamily`; envelope `(seq, family, variant, version, origin, actor, client, at, payload)`, payload in `postcard`, family ids registered in `types`. Variants are verb + noun PascalCase, each with a golden byte fixture; fixtures are never regenerated. `seq` strictly increasing, not contiguous; compare by order only. Store-derived inputs resolved in a `prepare` step; `apply` gets only a `store::Tx` (no clock, randomness, network, blob, settings or other store). Panics and errors roll back that submission only. Unknown `(family, variant)` refuses to open with a distinct exit status. Every mutating API takes `Actor { principal, reason, client }`. Keyed lookup hashes record their key generation; lookups try all live generations, newest first.
- **Lifecycle classes (AD-17):** op-logged, derived (versioned builder, not logged), journal (group commit at most every second, never referenced by op-logged rows), bookkeeping (op logs, intents, watermarks, schema versions), ephemeral, key file (`server.keys` only). Retention prunes are ops with an absolute cutoff.
- **Op log retention and consumers (AD-5, AD-11):** keep the log back to the older of the latest verified backup and the lowest durable watermark; nothing truncated without a verified snapshot. Watermarks advance in the same transaction as effects, effects idempotent on source `(store, seq)`. Alerts go through an injected `AlertSink` trait from `types`; thresholds in `types::limits`.
- **Write ordering (AD-8):** seal to temp file, fsync, rename, directory fsync, then DB commit, then success. Queue blobs use the server DEK; queue and account blob ids are distinct types. Blob collection re-checks references inside the account writer, 24-hour grace. Each op declares whether it grows storage.
- **Intents (AD-27):** no cross-database transactions; flows start in `global.db` or `queue.db` with a deterministic intent id, follow-ups idempotent, `IntentHandler` registry with a CI test, startup sweep never scans account databases.
- **Conventions:** typed newtype ids allocated in `prepare`, never reused; time as UTC Unix ms `i64` via injected `types::Clock`; `types::limits` holds every limit and the per-component memory budget. Spikes live under `spikes/sN-*/`, outside workspace members, end with `VERDICT.md` stating the exit rule, update the spine's Deferred section, and their code is removed. Commit scopes: `store` (store, vfs, types), `security` (crypto), `ci` (workflows, `layers.toml`, e2e harness).

## Cross-Story Dependencies

- Order inside the epic: 1.1 then 1.2. Spikes: 1.4 (S2) before 1.5 (S1); 1.6 (S4) needs 1.3 and 1.5 verdicts. Store chain: 1.7 needs S1; 1.8 needs 1.7; 1.9 needs S1, S2 and 1.7; then 1.10, 1.11, 1.12, 1.13, 1.14 in sequence; 1.15 needs 1.8 and 1.14; 1.16 needs 1.14. 1.17 (S5) and 1.18 (S6) are independent.
- A spike verdict can amend the spine: an S1 flip to redb + tantivy rewrites stories from 1.9 on; S2 fixes the `server.keys` byte format used by 1.10; until S1 exits, only `store` persists state.
- The e2e Docker harness created in 1.2 is extended, never duplicated, by later stories. The embedded-data provenance check in 1.2 is first exercised by story 3.11; SBOM entries by story 13.4.
- Downstream hooks: the non-restartable exit status from 1.11 is wired into the systemd unit by story 2.14; the inbound spool lands with inbound SMTP in Epic 2; the keyed-hash rotation test of 1.11 is reused by stories 3.1, 3.3, 5.1, 11.2, 11.3, 11.5, 15.1; disk-reserve refusal using the growth declaration of 1.12 is enforced in Epic 12; S5 feeds Epic 3 (IMAP) and AD-20 spam learning; S6 feeds Epic 4 (DMARC layer, MIME guard, resolver injection).
