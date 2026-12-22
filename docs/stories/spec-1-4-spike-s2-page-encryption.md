---
title: 'Story 1.4: Spike S2, page encryption'
type: 'feature'
created: '2026-12-20'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/spikes/s3-tls/VERDICT.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** FR-60 and AD-9 require every database page of `global.db`, `queue.db` and each `account.db` (rows and the FTS5 index) to be encrypted at rest through aws-lc-rs, with SQLite in WAL mode, but nothing has shown that a Rust VFS can do it safely and cheaply. The fallback candidate, SQLite3 Multiple Ciphers, would bring a second crypto library and so needs an owner decision. The `server.keys` byte format is also unfixed.

**Approach:** A throwaway spike in `spikes/s2-pages/` (own `[workspace]`, never shipped, built in Docker) with two prototypes behind the same test suite: a Rust VFS over `libsqlite3-sys` that seals each page through aws-lc-rs, and SQLite3MC 2.7.1 linked into the same rusqlite. A `server.keys` encoder and decoder prototype fixes that format. `VERDICT.md` applies the exit rule and records the measurements S1 needs; the spine Deferred section and the spike table record the result.

## Boundaries & Constraints

**Always:**
- Spike crate has its own `[workspace]` and committed `Cargo.lock`. Rust dependencies come from the spine Stack: rusqlite 0.43.0 (`bundled`), libsqlite3-sys 0.40.0 (SQLite 3.54.1), aws-lc-rs 1.19.0. SQLite is built with `SQLITE_TEMP_STORE=3` and FTS5. SQLite3MC 2.7.1 is built from its release source, pinned by SHA-256, for the second prototype only. A dev-only measurement crate needs no approval if it is used only inside the spike; anything else is reported, not added.
- Everything builds and runs in Docker (the CI image of `scripts/ci-image.sh`, or an image derived from it); `--locked` everywhere.
- Rust VFS: page size fixed (4096), every page sealed with aws-lc-rs (AES-256-GCM-SIV, or AES-256-GCM with bounded per-page subkeys: the spike picks one and writes the nonce argument), reserved bytes per page hold nonce, tag and key generation; main database, WAL and any journal are encrypted; the WAL shared-memory methods are implemented so one writer and concurrent readers work in WAL mode. `unsafe` is allowed in the spike, each block with a `// SAFETY:` comment.
- Both prototypes run the same suite: sentinel strings in rows and an FTS5 index never appear in plaintext in the database file, WAL or journal; a flipped bit in any page fails the read with an error; the wrong key fails before any row is returned; a large sort and an FTS5 merge leave no temporary file on disk.
- `server.keys` prototype: format version, entries each sealed under one KEK generation and carrying the KEK generation id and the server DEK generation id, the server lookup key sealed under the KEK; a truncated file, a flipped bit in any entry or an unknown version fails to open with an error and returns no partial key set.
- Measurements: per-page CPU overhead (seal and open, ns per 4 KiB page) and cold read latency against an unencrypted baseline, on the same database.
- Author `Romain G.`; no em dash; LF shell scripts; no commit.

**Never:** no workspace member, no `deny.toml`, `layers.toml` or workflow change, no SQLite3MC code outside `spikes/s2-pages/`, no fallback such as full-disk encryption adopted by default, no spine edit other than the S2 result in Deferred and the spike table.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Sentinels | rows and FTS5 index with sentinel strings, after checkpoint and before it | no sentinel in the db, `-wal` or `-journal` bytes | test fails |
| Tamper | one bit flipped in each page in turn | read errors (SQLITE_CORRUPT or IOERR), never altered data | N/A |
| Wrong key | open with another key | error before the first row | N/A |
| WAL concurrency | one writer, several readers on separate connections | readers see consistent snapshots; no error | N/A |
| Crash | process killed during writes, then reopened | database opens, integrity_check ok, no nonce reuse per the written argument | N/A |
| Temp files | large ORDER BY without index, FTS5 `optimize` | no file created besides db, wal, shm | test fails |
| server.keys damage | truncation at each offset, bit flip in each entry, version 0 and 255 | open fails with an error, no partial key set | N/A |

</frozen-after-approval>

## Code Map

- Spine `ARCHITECTURE-SPINE.md`: AD-9 (L205-216, Pages and Hierarchy), AD-4 data tree (L108-165, `server.keys`), AD-15 unsafe policy for `vfs` (L265), Stack rows L468-469, spike table L615, Deferred L666+.
- PRD `prd-tabellarius-2026-12-06/prd.md`: FR-60 L667, the FR-60 escalation L1132.
- `scripts/ci-image.sh`, `docker/ci.Dockerfile` (story 1.2): the build image.
- `spikes/s3-tls/` (story 1.3): layout to follow (own workspace, Dockerfile, `results/`, `VERDICT.md`).

## Tasks & Acceptance

**Execution:**
- [x] `spikes/s2-pages/{Cargo.toml,Cargo.lock,src/}`: Rust VFS prototype, SQLite3MC prototype, shared test suite, `server.keys` prototype.
- [x] `spikes/s2-pages/run.sh`: builds and runs everything in Docker, writes `results/*.json`.
- [x] `spikes/s2-pages/VERDICT.md`: nonce argument, reserved bytes layout, `server.keys` byte format, measurements, exit rule.
- [x] Spine spike table and Deferred updated with the S2 result.

**Acceptance Criteria:**
- Given `sh spikes/s2-pages/run.sh`, when it finishes, then every matrix row holds for both prototypes (or a prototype's failure is recorded as evidence) and `results/` holds the measurements.
- Given the verdict, when the spike closes, then it states Rust VFS confirmed, or SQLite3MC pending an owner decision on AD-10, or neither (FR-60 owner decision), and the spine records it.

## Verification

**Commands:**
- `sh spikes/s2-pages/run.sh` -- expected: exit 0, results written.
- `sh scripts/check.sh` -- expected: still exit 0.

## Implementation Notes

- One crate, two builds: `--features bundled` (unencrypted baseline and Rust VFS) and `--features mc` (baseline and SQLite3MC 2.7.1 linked through libsqlite3-sys's non-bundled path). The SQLite3MC amalgamation is fetched and SHA-256-checked by `spikes/s2-pages/Dockerfile`, built at `-O3` like the bundled SQLite.
- Cipher: AES-256-GCM-SIV, random 96-bit nonces drawn in batches per open file (one aws-lc-rs draw costs about as much as a seal). Reserved bytes 32: tag, nonce, format, 24-bit DEK generation. Associated data binds format, generation, file role and byte offset; page keys are per database and DEK generation.
- WAL: frame checksums masked with an HMAC (SQLite checksums the plaintext page); wal-index kept in process memory (AD-30), no `-shm` file. A frame page that fails to open during recovery reads as zeros only for a torn tail (`vfs::torn_tail`: authentication failure or never-written reserved bytes, the previous frame of the same WAL opens, no later one does); every other failure is an error, so a wrong key or a missing generation discards nothing.
- Rollback journal: page records sealed, headers, record page numbers and checksums in clear and unauthenticated. Kept as spike evidence only; the production rule is WAL only, the VFS refusing main journals.
- `server.keys` v1: DEK and signing key generations are 24-bit (the page format's width); strict all-or-nothing decoder with a unit test per refusal; `write_atomic` creates the temporary file with `O_EXCL` and mode 0600 and removes it on error.
- Suite: every row runs on the unencrypted baseline as a control. Rows added beyond the matrix: offline WAL tampering (frame headers, superseded frames), journal clear fields, `wal_recovery`, `wal_wrong_key`. SQLite3MC fails `wal_recovery` (it drops committed transactions silently after a damaged WAL frame); that failure is recorded as evidence.
- Measurements run in a `measure` profile without debug assertions; the suite keeps them. `run.sh` empties `results/` first and records the CI image tag and ID and the spike image ID.
- Result: Rust VFS confirmed (`spikes/s2-pages/VERDICT.md`). The spine update is left to the orchestrator.

## Spec Change Log

## Review Triage Log

Iteration 0 (reviewers: blind-hunter, edge-case-hunter, verification-gap).

| # | Finding | Verdict | Evidence | Route |
|---|---------|---------|----------|-------|
| 1 | WAL recovery zeroes any frame that fails to open; a wrong key or missing generation empties the WAL and the last close can delete committed frames | high | `vfs.rs` recovery branch zeroes on every open failure while the recovery lock is held; no test reopens with the right key after a wrong-key open | patch |
| 2 | `wal_recovery` passes when the database cannot be opened | medium | pass condition accepts `damaged_first.starts_with("error")` | patch |
| 3 | Nonce scan never reads the hot journal | medium | `NonceScan::files` reads db and `-wal` only; VERDICT says journal too | patch |
| 4 | Tamper rows flip page bytes only (no frame or journal headers, no superseded frames) | medium | offsets are `start + 24 + position` and journal page data only | patch |
| 5 | Unencrypted control does not run every row | low | four rows gated on `is_encrypted()` | patch |
| 6 | `server.keys` semantic refusals untested; signing-key length, generation width and missing KEK copy not validated | medium | grep finds the error variants only at their definitions; sweep fails earlier at authentication | patch |
| 7 | `write_atomic`: umask permissions, fixed temp name followed through symlinks, temp left on error, bare filename | medium | `create(true).truncate(true)`, no mode, no cleanup | patch |
| 8 | Generation widths disagree (24-bit page format vs u32 in server.keys); budget rotation undefined | medium | `MAX_GENERATION` vs `key_generation: u32`; HKDF info has no rotation counter | patch |
| 9 | Rollback journal headers and record page numbers unauthenticated; record checksums leak plaintext sums | medium | SQLite journal checksum covers page data only; AAD binds the journal offset | patch |
| 10 | Per-page replay not documented | medium | AAD binds role and offset, no per-page version | patch |
| 11 | Page 1 header guard never exercised | low | `bad_header_writes` never asserted | patch |
| 12 | VERDICT wording: repeated nonces explanation, "below" bound, kills vs power loss, image ID called digest | low | checkpoint reseals with a new nonce; q^2/2^97 = 2^-33 exactly; SIGKILL keeps the page cache | patch |
| 13 | Bench with debug assertions on; SQLite3MC at -O2 vs cargo release level | low | `[profile.release]` sets debug-assertions and overflow-checks | patch |
| 14 | results/ mixes runs; CI base image not recorded | low | file timestamps from different runs | patch |
| 15 | `Cargo.lock` and `results/` missing from the diff | false | excluded from the review diff by the orchestrator; both exist in the tree | reject |
| 16 | WAL opened with psow=0 fails every commit | low | `store` controls the open URI; no psow=0 path in production | reject |
| 17 | Shared-memory nodes keyed by path, not inode | low | AD-30 single process with fixed paths; noted for the production `vfs` story by the same AD | reject |
| 18 | Key bytes zeroed with `fill(0)` can be optimised away | low | spike only; production uses `zeroize` (Stack) through `crypto` handles (AD-9) | reject |
| 19 | `--messages 0`, `--crashes 0`, misspelled `--only` | low | `run.sh` passes fixed values | reject |
| 20 | environment.json values unescaped | low | rustc and CPU strings carry no quotes on the CI image | reject |
| 21 | FTS latency queries use half of `COMMON_WORDS` | low | cosmetic for the latency figure | reject |
| 22 | `--only` undocumented in USAGE | low | internal harness flag | reject |
