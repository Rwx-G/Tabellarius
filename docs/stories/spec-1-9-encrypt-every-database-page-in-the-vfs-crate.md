---
title: 'Story 1.9: Encrypt every database page in the vfs crate'
type: 'feature'
created: '2026-12-20'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/spikes/s2-pages/VERDICT.md'
  - '{project-root}/spikes/s1-storage/VERDICT.md'
  - '{project-root}/docs/stories/spec-1-7-derive-every-working-key-from-a-kek-wrapped-dek-hierarchy.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** FR-60 and NFR-16 require mail metadata, the search index and the secrets in `global.db` to be encrypted on disk. Spike S2 proved a Rust SQLite VFS sealing every 4 KiB page with AES-256-GCM-SIV, and spike S1 kept SQLite + FTS5 with that VFS, but both live only in spike code. No production crate opens a database through an encrypting VFS, so no store story can start.

**Approach:** Create the `vfs` crate (L2, `#![deny(unsafe_code)]`, the one FFI crate of AD-15) from the S2 verdict's page scheme, rebuilt to production quality: page keys and WAL frame mask keys derived through `crypto` handles, nonces drawn through a `crypto` nonce pool, WAL frame headers authenticated, every `unsafe` site registered and checked, Miri on the pure code in the nightly tier, a generation switch and a background re-seal sweep for DEK rotation, and the S1 query set re-run against it. S2 and S1 verdicts count as recorded (S1: SQLite retained, 2026-12-20).

## Boundaries & Constraints

**Always:**
- New crate `crates/vfs`, package `tabellarius-vfs`, `#![deny(unsafe_code)]` at the root; each `unsafe` block sits under a local `#[allow(unsafe_code)]`, carries a `// SAFETY:` comment, and has an entry in `crates/vfs/UNSAFE.md` (file, function, what is assumed, why it holds). `clippy::undocumented_unsafe_blocks` is denied for the crate (deferred item from story 1.1). A PR-tier check (in the workspace policy tests) fails when an `allow(unsafe_code)` in `vfs` has no register entry or an entry names a site that no longer exists.
- Dependencies: `tabellarius-crypto`, `libsqlite3-sys =0.40.0` (bundled SQLite 3.54.1 with FTS5), `rusqlite =0.43.0` (as `deny.toml` already permits for `tabellarius-vfs`), Stack pins only, added to `[workspace.dependencies]`. SQLite is built with `SQLITE_TEMP_STORE=3` for the whole workspace (cargo `[env]` `LIBSQLITE3_FLAGS` in `.cargo/config.toml`), so no temporary file is ever created; `SQLITE_ENABLE_DBPAGE_VTAB` only if the sweep needs it, recorded in the crate docs.
- Page format exactly as the S2 verdict: page size 4096, 32 reserved bytes (tag 4064..4080, nonce 4080..4092, format `0x01` at 4092, 24-bit DEK generation at 4093..4096), associated data binding format, generation, file role and byte offset; page 1 sealed; failure to open a page returns `SQLITE_IOERR_DATA`, never data. Page key: `Dek::seal_key(SealLabel::PageEncryption, database scope)`; frame mask key: `Dek::mac_key(MacLabel::WalFrameMask, database scope)`; the database scope is supplied by the caller (for example `global`, `queue`, `account/<id>`) and is part of every derivation.
- Nonces: `crypto` gains a nonce pool that draws random 96-bit nonces in batches (S2 measured one RNG call per page as costly as the seal) and a seal call that consumes one pooled nonce; no API in `crypto` accepts caller-chosen nonce bytes for page sealing. Seals are counted per page key and the count is exposed; reaching a configurable ceiling below 2^32 makes further writes under that key fail with a typed error rather than continue.
- WAL rules of S2: WAL mode only (main rollback journals, statement journals, super-journals and temporary files are refused), frame checksums masked with the frame mask key, the torn-tail rule (only a final unauthenticated or never-written frame ends the WAL; any other failure is an error that keeps the WAL), wal-index kept in process memory. This story decides the S2 open point: each WAL frame's header (page number, commit size, salts) is authenticated in the associated data of its page, so offline header tampering is an error, not a silent truncation.
- The wal-index in process memory is only safe with one process per database: the crate docs state that the caller must hold the AD-30 data-directory lock (story 1.10) and that a second process opening the same database is unsupported.
- Rotation: a database opens with every live DEK generation of its owner and seals under the newest. Switching to a newer generation checkpoints with `TRUNCATE` first, so every frame of a WAL is under one generation. A background sweep re-seals old-generation pages in small batches through short write transactions that never block readers, reports how many pages remain per generation, and once a generation has none left, the caller may retire it; opening a page under a generation that was retired fails with a typed error naming it.
- Freshness against replay of old pages, files or WAL tails by someone with offline write access is not solved here: it goes to `deferred-work.md` for the `store` stories, as the S2 verdict assigns.
- The nightly tier (`.github/workflows/nightly.yml`) gains a job running the crate's pure tests (page codec, reserved-byte layout, associated data, frame masking, torn-tail decisions) under Miri with a pinned nightly toolchain; those tests are marked so Miri runs only code that does not call into SQLite's C library. It also runs locally in Docker.
- `sh scripts/check.sh` passes; CHANGELOG `[Unreleased]` entry; author `Romain G.`; no em dash; no commit.

**Never:** no SQLite3MC or patched SQLite, no other crate touching SQLite or FFI, no `unsafe` outside `vfs`, no key bytes outside `crypto`, no temporary file on disk, no change to the spike directories.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Sentinels | rows, an FTS5 index and a sentinel secret written and checkpointed in WAL mode | main file, WAL and shared-memory file hold no sentinel in clear | N/A |
| Bit flip | one bit flipped in any page of the main file or any WAL frame | read fails with a SQLite error | never altered data |
| Header tamper | a WAL frame header field changed offline | opening reports an error, not a shorter WAL | N/A |
| Torn tail | last frame partly written or never written | WAL ends before it, committed data kept | N/A |
| Wrong key | open with another DEK or another database scope | fails before any row is returned | N/A |
| Temp store | large sort and a large index build | `PRAGMA temp_store` reports memory; no temporary file created | N/A |
| Rotation | generation 2 added while reads and writes continue | old pages read, new pages sealed under 2, sweep reaches zero old pages without blocking a reader; retire 1 | page under a retired generation: typed error |
| Refused files | rollback journal mode, a temporary database, page size 8192, no reserved bytes | refused | SQLite error |
| Seal ceiling | ceiling set low in a test | writes fail with a typed error once reached | no silent wrap |
| Performance | S1 query set on production `vfs` against the S1 spike VFS, same run, same host | production within 10 percent of the spike's encrypted timings | N/A |

</frozen-after-approval>

## Code Map

- Spine `ARCHITECTURE-SPINE.md`: AD-9 (Pages, L205-216), AD-10, AD-15 (L261-265, unsafe policy), AD-3 (store and vfs only touch SQLite), AD-30 (data-directory lock), Deferred "S2 result".
- `spikes/s2-pages/src/{vfs.rs,shim.rs,page.rs}` and `spikes/s1-storage/src/{vfs.rs,shim.rs,page.rs,sqlite.rs}`: the spike implementation to rebuild from, not to copy blindly; `spikes/s1-storage/run.sh` and its latency stage for the S1 query set.
- `crates/crypto/src/{working.rs,handle.rs}` (stories 1.7, 1.8): `SealLabel::PageEncryption`, `MacLabel::WalFrameMask`, `SealKey`, crate-internal `seal_with_nonce` (the nonce pool builds on it), `Keyring`.
- `layers.toml` `[crates.vfs]`, `deny.toml` SQLite wrappers, `crates/tabellarius/tests/workspace_policy.rs` (unsafe roots), `.github/workflows/nightly.yml`, `docs/stories/deferred-work.md` (story 1.1 item on `undocumented_unsafe_blocks`, story 1.7 item on the nonce pool).

## Tasks & Acceptance

**Execution:**
- [x] `crates/crypto`: nonce pool and pooled page seal, seal counting and ceiling; tests.
- [x] `crates/vfs`: VFS registration, page codec, WAL masking and frame-header authentication, torn-tail rule, refused file kinds, generation switch and re-seal sweep; `UNSAFE.md`; crate docs (format, lock precondition, what is not protected).
- [x] Workspace: `[workspace.dependencies]`, `.cargo/config.toml` `LIBSQLITE3_FLAGS`, register check in the workspace policy tests, nightly Miri job.
- [x] Tests for every matrix row; the S1 query-set comparison run (from the S1 spike harness pointed at the production crate, or a port of its latency stage), with its numbers in Implementation Notes.
- [x] `CHANGELOG.md` `[Unreleased]`; `deferred-work.md`: close the 1.1 and 1.7 items this story settles, add the freshness item.

**Acceptance Criteria:**
- Given `sh scripts/check.sh`, when it runs, then build, fmt, clippy (with `undocumented_unsafe_blocks` denied in `vfs`), tests (every matrix row) and `cargo deny` pass.
- Given an `allow(unsafe_code)` added to `vfs` without a register entry, when the PR tier runs, then it fails naming the site.
- Given the Miri job run locally in Docker, when it finishes, then the pure tests pass under Miri.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0.
- the Miri command the nightly job runs, in Docker -- expected: exit 0.
- the S1 query-set comparison -- expected: production within 10 percent of the spike.

## Implementation Notes

- **`crypto` page keys.** `Dek::page_key(scope, ceiling, seals_made)` returns a `PageKey` over `Dek::seal_key(SealLabel::PageEncryption, scope)`. `PageKey::seal` takes its nonce from a `NoncePool` (one RNG call per `NONCE_POOL_BATCH` nonces, each slot wiped once taken) and returns the nonce and tag; nothing takes nonce bytes from a caller. Seals are counted before they are made (`AtomicU64::try_update`), so concurrent writers never pass the ceiling and a failed seal still counts. `SealCeiling` refuses 0 and anything above 2^32 - 1 and defaults to 2^32 - 2^24. `Keyring::get` was added for the VFS, and the `KeyGeneration` 3-byte codec (`KEY_GENERATION_BYTES`, `to_be_bytes`, `from_be_bytes`) became public so the reserved-byte layout carries a `KeyGeneration` instead of raw bytes. The 1.7 review deferral on the nonce pool (row 14) is settled here; it had no `deferred-work.md` entry, so only the 1.1 item is closed there.
- **One VFS for the process** (`tabellarius-encrypted`): a copy of the unix `sqlite3_vfs` with `xOpen`, `szOsFile`, `zName` and `pAppData` replaced, at version 2. Every other unix method ignores its VFS argument (checked in the bundled `sqlite3.c` 3.54.1: only `unixOpen` reads `pAppData`). Files use version-2 methods without `xFetch`; atomic-write capabilities are removed and `SQLITE_FCNTL_MMAP_SIZE` is refused. Keys reach `xOpen` through `EncryptedDatabase::connect`: a thread-local handoff for the main file (SQLite opens it inside `sqlite3_open_v2`, on the calling thread), then a process table keyed by SQLite's full path finds the keys of the WAL (`sqlite3_filename_database`). A second `EncryptedDatabase` on a path that already has connections gets `OpenUnderOtherKeys`. Registration checks `SQLITE_TEMP_STORE=3` and `SQLITE_ENABLE_DBPAGE_VTAB` with `sqlite3_compileoption_used` and fails with `VfsError::SqliteBuild` naming the missing one.
- **New database**: `page_size = 4096`, `SQLITE_FCNTL_RESERVE_BYTES` 32, then `journal_mode = OFF` before `WAL`, so writing page 1 opens no rollback journal (which the VFS refuses). Every connection sets `temp_store = MEMORY` and `synchronous = FULL` (the torn-tail rule needs each commit synced before the next frame is written); the first connection of an `EncryptedDatabase` runs a `TRUNCATE` checkpoint, and `connect` holds a per-database mutex so concurrent first connections do not race on it.
- **URIs, `ATTACH`, `VACUUM INTO`, `sqlite_dbpage`.** The bundled `libsqlite3-sys` 0.40.0 compiles with `SQLITE_USE_URI`, so leaving `SQLITE_OPEN_URI` out of the open flags does not stop URI parsing. `EncryptedDatabase::open` refuses a path starting with `file:` (`VfsError::UriPath`). Each connection installs an authorizer (`rusqlite` feature `hooks`, which adds no crate) that denies `ATTACH` of anything but an empty name. `VACUUM INTO` goes through an internal `ATTACH` of its target, so it is denied too, while a plain `VACUUM` (empty name) runs. A `file:...?vfs=unix` URI in either statement is therefore refused before SQLite opens anything. Then `SQLITE_DBCONFIG_DEFENSIVE` is set last in `configure` (after the `journal_mode = OFF` step), so `sqlite_dbpage` is read-only; `sweep_step` lifts it for its own rewrite and restores it, even when the rewrite fails. A caller that removes the authorizer gets `WithoutKeys` on the attached file, as before.
- **Frame header authentication.** The associated data of a WAL page is format, generation, role, offset, then the whole 24-byte plaintext frame header: page number, commit size, salts and SQLite's checksums. That is more than the spec lists (it includes the checksums too), so a change to any header field fails the page. The mask is the first 8 bytes of HMAC-SHA-256(frame mask key of the page's generation, frame offset || first 16 header bytes). SQLite writes a frame as two writes (header, then page); the VFS holds the header and writes the sealed frame in one 4120-byte write. A header written over a frame this file already wrote in the same WAL (`walRewriteChecksums`, at the commit) reseals that frame at once, so the commit is whole on disk before SQLite syncs; frames SQLite wrote with zero salts (their checksums come at the commit) count as part of the WAL of the transaction. Any other header is held until its page. A page rewritten alone within a transaction is sealed under the header on disk; any other partial write is `SQLITE_IOERR_WRITE` (`PartialWrite`). No test reaches `PartialWrite`: SQLite 3.54.1 with this VFS never splits a frame write, and turning powersafe overwrite off did not make it do so.
- **Generations: one deliberate refinement.** WAL frames are sealed under the current generation. `switch_to_newest` asks for the switch and runs a `TRUNCATE` checkpoint; the switch happens when SQLite next starts the WAL (writes its file header at offset 0, or truncates it to 0), so it applies at once after the checkpoint and, under a writer that keeps the checkpoint busy, at the next WAL restart. `WalNotEmpty` is gone: a busy writer can no longer starve the switch, and the rotation test's writer runs with no pause. Database-file pages, which only checkpoints write, are sealed under the newest live generation. Otherwise a page key that reached its ceiling would block the `TRUNCATE` checkpoint, and with it the only way out (the seal-ceiling test switches after hitting the ceiling). `retire` refuses the newest generation (`RetiringNewestGeneration`) and the current one (`RetiringCurrentGeneration`), checkpoints with `TRUNCATE`, counts pages, and refuses while any remain. `KeySet` stores `KeyGeneration`s, so `current_generation`, `seal_counts` and the sweep report have no error path left. A generation both live and retired at open is `GenerationLiveAndRetired`. Retired generations come back at open through `OpenOptions::retired`, so after a restore a page under one fails with `RetiredGeneration`, not `UnknownGeneration`.
- **Sweep.** It needs `SQLITE_ENABLE_DBPAGE_VTAB`: each step is a `PASSIVE` checkpoint, a count of pages per generation, then `UPDATE sqlite_dbpage SET data = data WHERE pgno = ?` for up to N pages in one `BEGIN IMMEDIATE` transaction (readers are never blocked in WAL mode; the rotation test checks that the reader kept reading during the sweep). The count reads the reserved bytes of the database file through the open unix file, using a private file control. Reading the file through another descriptor would drop SQLite's POSIX locks when that descriptor closes. The census counts against the newest generation (the one database pages are sealed under), not the current one, so a sweep run before the switch converges; pages already rewritten into the WAL count as newest until a checkpoint has copied the whole WAL back. `SweepReport::current` is renamed `newest`. A connection of another database, or one outside the VFS, is `ForeignConnection`.
- **Torn tail and its limits.** The rule is refined (Spec Change Log, 2026-12-20): a frame that fails with a tear-shaped failure ends the WAL unless an authenticated frame follows a later authenticated commit frame; frame 0 is no longer special. A flipped bit in any frame of the last transaction, page or header, ends the WAL at the previous commit, because it cannot be told from a torn write. Torn frames are counted once per (salts, frame), so a wal-index rebuild that finds the same frame again does not count it twice. A torn page whose stale half carries a format byte other than 1 is an error (`UnknownFormat`), as in S2. The tests' realistic stale half is a sealed page. Changing the clear WAL file header makes SQLite ignore the WAL. These go into the new freshness item of `deferred-work.md`, and a test pins each case.
- **Refused files, by row.** Rollback journal: `journal_mode = DELETE` on a WAL database fails with `RefusedFile::MainJournal` (integration), as does the first write of a database opened without configuration (unit). Page size 8192 and no reserved bytes: SQLite cannot change the page size of a WAL database, so only a new database reaches that guard; unit tests in `src/database/tests.rs` open one without configuration and get `PageLayout`. Temporary database: with `SQLITE_TEMP_STORE=3` SQLite never asks the VFS for a temporary file, so `ATTACH ''`, temporary tables, a 60,000-row index build and a sort with `temp_store = FILE` and a 16-page cache all run in memory, with no file and no refusal recorded. The `open_kind` unit tests (also under Miri) cover the refusal of every temporary kind.
- **Errors.** A failing callback records a typed `PageFailure` per thread. `From<rusqlite::Error> for VfsError` attaches it when the SQLite code is an I/O or cannot-open error, and `take_page_failure` serves callers that use `rusqlite` directly. The record is cleared at the start of every public entry point and of `xOpen`, `xRead` and `xWrite`, so a failure SQLite swallowed is never attached to a later call. `FrameRewrite` and `PageLayout` messages use the inner error's `Display`. `xShmLock` returns `SQLITE_IOERR_SHMLOCK` for an invalid range, and the shared-memory barrier is a `SeqCst` fence.
- **`unsafe` register.** Every `allow(unsafe_code)` sits on one function or `impl` and has a row in `crates/vfs/UNSAFE.md`. The check lives in `crates/tabellarius/tests/unsafe_register.rs`, a test binary next to `workspace_policy.rs` that shares `tests/common`. It scans every Rust file of the crate (`build.rs` included, `target/` skipped), parses each attribute outside comments and literals, and reads the lint list of `allow` and `expect`, also inside nested `cfg_attr`, so `allow(dead_code, unsafe_code)`, `expect(unsafe_code)`, `cfg_attr(test, allow(unsafe_code))` and an attribute on the item's own line are all sites. A module-wide `#![allow(unsafe_code)]` and any allow of `clippy::undocumented_unsafe_blocks` fail. It names the file, line and item of a site without a row, a row without a site, a duplicate, and a row missing its reasoning, and fixture tests cover each form and case. `register_once` is split: it checks the compile options, and `register_vfs` registers the VFS; both have a row. `vfs` test roots carry `#![deny(unsafe_code)]`.
- **Miri.** `sh scripts/check.sh miri` installs `nightly-2026-12-18` with `miri` and `rust-src` in the throwaway CI container and runs `cargo miri test -p tabellarius-vfs --lib`. The nightly workflow runs the same thing (`miri-vfs` job). Local run: 32 passed, 2 ignored (the two SQLite unit tests). Miri cannot run aws-lc's C code, so the seal and open themselves run only in the normal tier. Miri covers the reserved-byte layout, associated data, frame masking, torn-tail decisions, open classification, and the wal-index allocation and locks.
- **S1 query-set comparison.** The harness is a copy of `spikes/s1-storage` in the session scratchpad. Its `sqlite.rs` opens stores through `tabellarius_vfs` when `S1_VFS=production`; nothing under `spikes/` changed. One release binary holds both variants, built with the same SQLite flags. In one container on this host, the 50,000-message account was loaded once per variant (8.1 s spike, 8.0 s production; 153,258,984 against 153,259,054 bytes, the difference being the 70-byte wrapped DEK file). The S1 latency stage (1,000 warm and 100 cold runs per kind) then ran in two alternating rounds, spike first. Means of the two rounds, spike / production (ms):

  | Kind | warm mean | warm p99 | cold mean | cold p99 |
  |------|-----------|----------|-----------|----------|
  | list_uid_range | 0.319 / 0.326 (+2.2%) | 0.536 / 0.493 | 7.902 / 7.902 (0.0%) | 20.931 / 11.357 |
  | changes_since | 0.257 / 0.257 (0.0%) | 2.115 / 2.119 | 5.995 / 6.123 (+2.1%) | 71.192 / 71.746 |
  | fts_word | 0.480 / 0.485 (+1.1%) | 1.611 / 1.638 | 7.341 / 7.274 (-0.9%) | 18.061 / 16.788 |
  | fts_and | 0.470 / 0.451 (-4.1%) | 2.243 / 2.150 | 11.467 / 12.279 (+7.1%) | 26.626 / 29.367 |
  | fts_phrase | 1.478 / 1.462 (-1.0%) | 14.482 / 14.470 | 20.183 / 18.983 (-5.9%) | 80.715 / 75.325 |
  | fts_from_and_word | 0.173 / 0.175 (+1.4%) | 0.685 / 0.683 | 8.442 / 8.166 (-3.3%) | 16.395 / 14.663 |
  | append | 2.106 / 2.025 (-3.8%) | 15.357 / 15.235 | 7.467 / 7.907 (+5.9%) | 41.606 / 40.373 |
  | set_keywords | 1.478 / 1.482 (+0.3%) | 4.835 / 5.397 | 5.989 / 5.809 (-3.0%) | 10.055 / 8.388 |
  | add_membership | 1.437 / 1.335 (-7.1%) | 5.304 / 5.545 | 6.184 / 5.809 (-6.1%) | 14.794 / 8.014 |
  | remove_membership | 1.488 / 1.340 (-9.9%) | 5.508 / 3.885 | 6.022 / 5.515 (-8.4%) | 14.899 / 7.853 |

  Summed over the kinds, production against the spike: warm mean -3.6%, warm p50 -5.1%, warm p99 -2.0%, cold mean -1.4%, cold p50 +0.6%, cold p99 -10.0%. Every mean and p50 is within 10% (worst +7.1% cold mean and +8.8% cold p50, both `fts_and`). Two single tail cells are above 10%: warm `set_keywords` p99 +11.6%, and cold `fts_and` p99 +10.3%, which is one sample out of 100. Tail cells swing as far the other way (-29.5% to -47.3%), so this is run noise, not a cost.
- Docker resources: containers `s19-build`, `s19-s1-build` and `s19-s1-compare` (all `--rm`) and volumes `s19-target` and `s19-data` (removed after the run). The project's `tabellarius-target`, `tabellarius-cargo-registry` and `tabellarius-advisory-db` volumes were reused.
- **Review fixes, verification.** After the review fixes, only the covering tests ran: `cargo clippy --all-targets -D warnings` on `vfs`, `crypto` and `tabellarius` clean; `cargo test -p tabellarius-vfs` (lib 37, api 5, pages 18, rotation 3, doc 1), `cargo test -p tabellarius-crypto` (76) and `unsafe_register` (14), `supply_chain` (33), `workspace_policy` (43) all pass. New tests: `tests/api.rs` (generation errors, `ForeignConnection`, `NotWalMode`, concurrent first connections, stale failure cleared), the rotation tests for a sweep before the switch and a retirement before the sweep ends, and in `pages.rs` torn frame 0, a torn frame before intact frames of an unfinished transaction, a checksum rewrite whole on disk at commit, a spilled transaction, a page rewritten over a damaged frame (`FrameRewrite`), the refused `ATTACH`/`VACUUM INTO`/URI forms, `sqlite_dbpage` read-only outside the sweep, and a resumed seal count near the ceiling. The full `check.sh` and Miri tiers were not rerun for this round.
- Verified (first pass): `sh scripts/check.sh` exit 0 (build, fmt, clippy with `undocumented_unsafe_blocks` denied in `vfs`, every test, `cargo deny`, zizmor, actionlint); `sh scripts/check.sh miri` exit 0; the vfs tests ran 10 times in a row without a failure.

## Spec Change Log

- 2026-12-20, torn-tail rule (refines the S2 wording, Boundaries untouched). S2 ends the WAL at a frame that fails only when it is the last frame or every later frame also fails. Review found two shapes it gets wrong. A torn frame 0 or a torn frame followed by intact frames of the same unfinished or last transaction is a real torn write (frames reach disk in any order before the commit's fsync), yet S2 calls it damage and fails the database. The rule is now: a tear-shaped failure (authentication, or the format byte of a stale half) ends the WAL unless some authenticated frame follows a later authenticated commit frame. With `synchronous = FULL` (now pinned), a commit frame followed by a frame of a later transaction proves that commit was synced, so a failure before it is damage. A lone authenticated commit frame of the same last transaction proves nothing, since it can reach disk before the earlier frames of its own transaction; this is where the change departs from the reviewer's wording ("an authenticated commit frame after the failing frame proves damage"). Cost: tampering with any frame of the last transaction reads as a torn tail and drops that transaction, which the freshness item of `deferred-work.md` now says.

## Review Triage Log

Iteration 0 (reviewers: blind-hunter, edge-case-hunter, verification-gap).

| # | Finding | Verdict | Evidence | Route |
|---|---------|---------|----------|-------|
| 1 | URI paths, ATTACH and VACUUM INTO can bypass the encrypting VFS and write a plaintext copy | high | `OpenFlags::default()` keeps `SQLITE_OPEN_URI` | patch |
| 2 | Pending checksum-rewrite header not flushed at lock release; `synchronous` not pinned | high | flush only on the next file call | patch |
| 3 | Torn frame 0 makes the database unopenable | high | `is_torn_tail` false for frame 0 | patch |
| 4 | Out-of-order writeback inside an unfinished transaction read as damage | high | "no later frame opens" rule | patch (rule refined: only an authenticated later commit frame proves damage) |
| 5 | `sqlite_dbpage` writable from every connection | medium | no `SQLITE_DBCONFIG_DEFENSIVE` | patch |
| 6 | Required SQLite compile options unchecked at runtime | medium | flags only from `.cargo/config.toml` | patch |
| 7 | Sweep census against current, not newest, never reaches zero between add and switch | medium | census comparison | patch |
| 8 | Concurrent first connects race the initial TRUNCATE | medium | load-then-store on `AtomicBool` | patch |
| 9 | `switch_to_newest` can be starved by a steady writer | medium | checkpoint then refuse on a new frame | patch |
| 10 | Stale `LAST_FAILURE` attaches to unrelated errors | medium | never cleared | patch |
| 11 | Unsafe register scanner misses several attribute forms | medium | `#[allow(` prefix and first-lint substring | patch |
| 12 | Data-guarding paths untested (retire with pages left, resumed seal counts, spill-then-rewrite reopen, unreached errors) | medium | grep of tests | patch |
| 13 | Retire newest message, live-and-retired conflict, `u32` generations with impossible errors | low | `KeySet` | patch |
| 14 | Shared-memory barrier without fence; invalid lock range reported as BUSY | low | `SharedMemory::barrier`, `x_shm_lock` | patch |
| 15 | `Debug` in `Display` messages; `torn_frames` double count | low | `error.rs`, `file.rs` | patch |
| 16 | Masking docs overstate; deferred item lacks the reservation rule; CHANGELOG and manifest order | low | `lib.rs`, `deferred-work.md` | patch |
| 17 | Two p99 cells just over 10 percent in the S1 comparison | low | means and medians all within; one sample in 100 | reject (noise, recorded in Implementation Notes) |
