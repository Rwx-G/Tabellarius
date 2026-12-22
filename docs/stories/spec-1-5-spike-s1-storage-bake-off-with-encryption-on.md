---
title: 'Story 1.5: Spike S1, storage bake-off with encryption on'
type: 'feature'
created: '2026-12-20'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/spikes/s2-pages/VERDICT.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** AD-3, AD-9 and AD-21 assume SQLite + FTS5 with the S2 page cipher as the storage engine. The PRD makes memory (NFR-1, NFR-2), latency warm and cold (NFR-6), crash consistency and durability (NFR-11, NFR-12) and op-log replay (NFR-15) the deciding targets, and the alternative redb + tantivy has never been measured against them with encryption on. No other crate may persist state until this is decided.

**Approach:** A throwaway spike in `spikes/s1-storage/` (own `[workspace]`, Docker) implements one store API slice twice, on SQLite + FTS5 through the S2 Rust VFS and on redb + tantivy with equivalent encryption, drives both with the same generated reference load, kill loops, power-loss runs and op-log replay, and measures them. `VERDICT.md` applies the exit rule; the spine Deferred entry "Storage engine" and the spike table record the result.

## Boundaries & Constraints

**Always:**
- Own `[workspace]`, committed `Cargo.lock`, Docker builds with `--locked`. SQLite side uses Stack rows (rusqlite 0.43.0 bundled with FTS5 and `SQLITE_TEMP_STORE=3`, libsqlite3-sys 0.40.0, aws-lc-rs 1.19.0) and the S2 VFS code (copied from `spikes/s2-pages/`, AES-256-GCM-SIV pages, WAL only). The redb + tantivy side uses the latest released versions on the day (recorded with their licenses, which must pass the root `deny.toml` license policy); those two crates are the spine's named alternative and need no further approval. Any other dependency is reported, not added, except dev-only measurement helpers used only inside the spike.
- Equivalent encryption for redb + tantivy: every byte they persist (redb file through a custom storage backend; tantivy segment, store and meta files through a custom directory) sealed with aws-lc-rs under the same key scheme, so no plaintext sentinel reaches the disk; the spike proves it with the S2 sentinel scan.
- Store API slice, identical on both engines, which is also the canonical query set: append a message with its metadata and index rows; set keywords; add and remove a mailbox membership; list a mailbox by UID range; changes since a `seq` (incremental resync); full-text query (one word, two words AND, phrase, word plus a header field).
- Every committed change appends a deterministic op to an op log in the same transaction (NFR-15); replay onto an empty store must give a logical dump equal to the original.
- Reference load generated deterministically from a seed: 50 Mailbox accounts of 10,000 to 50,000 messages, message size median 75 KB. Message bodies are blobs outside the engines (AD-4): the engines hold metadata and the full-text index of the indexed text. The spike states how much text it indexes per message and why, and writes blobs to disk only where a measurement depends on them (NFR-2 import).
- Memory is anonymous resident memory (`RssAnon` from `/proc/<pid>/status`, page cache excluded), sampled over time: idle with the 50 accounts open (NFR-1) and peak during the import of a synthetic account of 100,000 messages and 10 GB (NFR-2).
- Latency on a 50,000-message account: p99 of each canonical query, warm and cold. Cold = handles closed, page cache evicted for the store files (`posix_fadvise(DONTNEED)` or equivalent, method recorded), first access timed.
- NFR-11: 1,000 forced kills (SIGKILL) per engine during mixed writes, including runs on a full data volume; after each, the store opens, passes its integrity check, and holds every acknowledged write; recovery time on a 5 GB account reported.
- NFR-12: power-loss runs that drop unsynced writes (a fault-injecting filesystem or block device such as LazyFS or dm-flakey in a privileged container, built from a pinned source); every acknowledged write present afterwards. If the host cannot provide such a device, the verdict marks NFR-12 pending with what was tried, and the run is listed for the owner.
- Query-layer code size per engine (lines of Rust for the slice, excluding shared code and tests).
- Author `Romain G.`; no em dash; LF shell scripts; no commit.

**Never:** no workspace member, no `deny.toml`, `layers.toml` or workflow change, no silent fallback if neither engine meets the targets (that goes to the owner as an FR-60 decision), no spine edit other than the S1 result in Deferred and the spike table.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Sentinels | sentinel text in metadata and indexed text, both engines | no sentinel in any persisted file | test fails |
| NFR-1 idle | 50 accounts open, 10 min | RssAnon recorded per engine against 256 MB | recorded |
| NFR-2 import | 100,000 messages, 10 GB | peak RssAnon recorded against 1 GB | recorded |
| NFR-6 warm / cold | canonical queries on 50,000 messages | p99 per query against 50 / 200 / 500 ms | recorded |
| NFR-11 kills | 1,000 SIGKILLs in mixed writes, some on a full volume | integrity ok, no acknowledged write lost, recovery time | failure recorded per kill |
| NFR-12 power loss | dropped unsynced writes | every acknowledged write present | pending if no device |
| NFR-15 replay | op log replayed onto an empty store | logical dump equal | test fails |

</frozen-after-approval>

## Code Map

- Spine `ARCHITECTURE-SPINE.md`: AD-3 (L102-106), AD-4 (L108-165), AD-5 op log (L167-179), AD-8 write ordering (L193-203), AD-9 (L205-216), AD-21 (L318-322), spike table S1 row, Deferred "Storage engine" and "S2 result".
- PRD `prd.md`: NFR-1, NFR-2 (L939-940), NFR-6 (L944), NFR-11, NFR-12 (L952-953), NFR-15 (L956); `addendum.md` "Targets the storage spike must measure" (L40-49).
- `spikes/s2-pages/` (story 1.4): the VFS, page cipher, sentinel scan and Docker layout to reuse.

## Tasks & Acceptance

**Execution:**
- [x] `spikes/s1-storage/{Cargo.toml,Cargo.lock,src/}`: store API slice on both engines, op log, generator, harnesses.
- [x] `spikes/s1-storage/run.sh` (and sub-scripts): builds and runs each measurement in Docker, writes `results/`, leaves no container; long runs can be selected separately.
- [x] `spikes/s1-storage/VERDICT.md`: every measurement against its target, code size, exit rule.
- [x] Spine spike table and Deferred updated with the S1 result.

**Acceptance Criteria:**
- Given the runs, when they finish, then every matrix row has its evidence in `results/` for both engines (or a recorded reason it is pending).
- Given the verdict, when the spike closes, then it applies the exit rule (SQLite stays unless it misses NFR-1, NFR-2 or NFR-6 warm and cold while redb + tantivy meets them; neither meeting them goes to the owner) and the spine records it.

## Verification

**Commands:**
- `sh spikes/s1-storage/run.sh` -- expected: exit 0, results written.
- `sh scripts/check.sh` -- expected: still exit 0.

## Implementation Notes

- Result and every measurement: `spikes/s1-storage/VERDICT.md`; evidence in `spikes/s1-storage/results/` (one full run, then the stages touched by the review fixes rerun: build, sentinels, codesize, recovery, powerloss, kill summary).
- NFR-12 was measured, not left pending: LazyFS 0.3.1 built from SHA-256-checked tarballs in a privileged container, with a negative control per engine (`synchronous = OFF` for SQLite, `Durability::None` for redb) that loses acknowledged writes.
- Spike-only dependencies: redb 5.0.1 and tantivy 0.27.0 (the spine's named alternative); nothing added to the workspace.
- Verified by the orchestrator after the review: `sh spikes/s1-storage/run.sh build sentinels codesize` exit 0 (28 unit tests), then `run.sh clean`.

## Spec Change Log

## Review Triage Log

Iteration 0 (reviewers: blind-hunter, edge-case-hunter, verification-gap). None of the findings bears on the engine decision: SQLite meets every target with a wide margin and redb + tantivy trails it on every axis that differs.

| # | Finding | Verdict | Evidence | Route |
|---|---------|---------|----------|-------|
| 1 | NFR-12 negative control counts any failure as a detected loss; no control for redb + tantivy | medium | `detected = pass == false` | patch |
| 2 | Power-loss and recovery runs count failed cuts, children never ready and zero-ack runs as passes | medium | `clear_cache` error recorded only; 28 of 100 redb runs without acks | patch |
| 3 | Nested stage errors exit 0 | low | `default`/`quick_repair`/`tested` not inspected | patch |
| 4 | Kill summary by string matching; resume with other counts; filler error still counted as full volume | low | `summarize_kills` | patch |
| 5 | `code_lines` stops at an indented `#[cfg(test)]`, understating the SQLite encryption layer; counting differs per engine | medium | `page.rs:149`, 102 instead of about 190 | patch |
| 6 | Sentinel coverage passes with zero units checked | low | read errors ignored | patch |
| 7 | redb zero trailer over a non-zero payload read as zeros; chunk generation truncated past 2^24 | low | `open_unit`, `ChunkCipher::seal` | patch |
| 8 | LazyFS fifo open blocks forever when LazyFS died | low | blocking `open` for write | patch |
| 9 | `run.sh` reuses old stores, wipes evidence before build, loses deny status, hard-codes versions | medium | `s1-data` not cleared; pipe without pipefail | patch |
| 10 | VERDICT caveats missing (freshness, spike blobs, tmpfs, WSL2 cold reads, no deletes, replay from generator, synthetic text, tantivy commit per ack and index check after catch-up, torn writes, NFR-11 rule for redb, NFR-1 cache ceiling) | medium | review reading of VERDICT.md against the code | patch |
| 11 | Full-volume kills on tmpfs, not ext4 | low | `--tmpfs /full` | defer (nightly NFR-11 gate, story 1.14) |
| 12 | IMPORT_BATCH=0 loops; filler unbounded on a volume that never fills | low | developer-only inputs | reject |
| 13 | `Cargo.lock`, `results/` and the spine update missing | false | excluded from the review diff; the spine is updated by the orchestrator | reject |
