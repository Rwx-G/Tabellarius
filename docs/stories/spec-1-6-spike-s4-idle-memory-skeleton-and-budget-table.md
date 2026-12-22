---
title: 'Story 1.6: Spike S4, idle memory skeleton and budget table'
type: 'spike'
created: '2026-12-20'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/spikes/s1-storage/VERDICT.md'
  - '{project-root}/spikes/s3-tls/VERDICT.md'
  - '{project-root}/docs/stories/spec-1-5-spike-s1-storage-bake-off-with-encryption-on.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** NFR-1 caps anonymous resident memory at 256 MB with every listener, 150 TLS sessions and 50 accounts open, and NFR-3 caps idle CPU at 2 percent of one core. AD-1 fixes initial pool sizes and the conventions promise a per-component memory budget in `types::limits`, but nothing has measured a process shaped like the server, so no crate can size its caches against a known budget.

**Approach:** Build a throwaway skeleton under `spikes/s4-memory/` that binds the server's listeners on the AD-1 runtime, holds 150 idle TLS sessions on the S3 stack and 50 account stores open on the S1 engine with S2 encryption, and samples `RssAnon` and CPU for 10 minutes per allocator. The verdict picks the allocator and any AD-1 size change, and the measured split fills a per-component budget table in `types::limits` (the one production change of this story).

## Boundaries & Constraints

**Always:**
- Spike pattern of S1 to S6: own `[workspace]` and committed `Cargo.lock`, Docker build from the CI image (`scripts/ci-image.sh`), `run.sh` (LF, resumable stages, removes every Docker object it created, all prefixed `s4`), `results/` with machine-readable output, `VERDICT.md` with the exit rule and its result. Nothing under other `spikes/` directories is modified; S1 and S2 engine code may be copied in, unchanged where possible.
- Skeleton: one multi-thread Tokio runtime with `min(cores, 4)` workers, 16 blocking threads and a 2-permit hash semaphore; listeners on 25, 465, 587, 993, 143, 80, 443 and a loopback admin listener; implicit TLS on 465, 993 and 443 with rustls on aws-lc-rs at the S3 configuration; STARTTLS answered on 25, 587 and 143 far enough to hold a TLS session. Each connection is one task holding the buffers a real session would hold at idle (state the sizes in the verdict).
- Load: 150 TLS sessions held idle, spread over the implicit-TLS and STARTTLS ports by a client in a separate container; 50 account stores opened as the S1 engine (SQLite + FTS5 through the S2 VFS, encryption on), each with its write connection and the AD-3 read pool, populated by the S1 workload generator at a stated per-account size; blobs on disk, not in memory.
- Measurement: `RssAnon` of the server process sampled every second for 10 minutes after a warm-up, reported as median and peak; a per-component split (runtime and listeners, TLS sessions, store page caches, read pools, channel depths) measured by adding the components one at a time, each step a separate run; average CPU over the 10 minutes against NFR-3's 2 percent of one core. The same method (`RssAnon` sampling of the process) is written so the nightly NFR-1 gate can reuse it.
- Allocators: the system allocator (glibc malloc, also with `MALLOC_ARENA_MAX=2` as configuration only) and at least one alternative allocator crate, named and pinned in the spike only. Exit rule for the allocator: keep the system allocator unless an alternative cuts median `RssAnon` by 20 percent or more at equal CPU; adopting an alternative is a new production dependency and is recorded as an owner decision in `deferred-work.md`, not added to the workspace.
- Exit rule for the spike: the scenario stays under 256 MB `RssAnon` with the retained allocator and sizes; otherwise the verdict proposes the size changes that bring it under, measured.
- Production change: `crates/types/src/limits.rs` (module `types::limits`) holds the per-component budget table with the initial values the spike supports (SQLite page cache per connection, read pool size, `moka` cache budgets, channel depths, in-flight bytes, sandbox children), each a named constant with a doc comment citing the S4 measurement; `sh scripts/check.sh` passes.
- The spine is not edited by the implementer; the verdict proposes the text for the spike table, the AD-1 sizes and the Deferred entry "Allocator and pool sizes".
- Author `Romain G.`; no em dash; no commit.

**Never:** no production code besides `types::limits` and its tests, no new dependency in the workspace, no Docker object without the `s4` prefix, no change outside `spikes/s4-memory/`, `crates/types/` and the spec's Implementation Notes.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Full scenario | all listeners, 150 TLS sessions, 50 accounts, 10 min, per allocator | median and peak `RssAnon`, average CPU, in `results/` | a run that loses sessions or fails to open a store fails the stage |
| Component split | listeners only; plus TLS; plus stores; plus read pools | one figure per step | N/A |
| Over budget | the full scenario exceeds 256 MB | verdict proposes and measures smaller sizes | N/A |
| Teardown | `run.sh` ends, successfully or not | no `s4` container, network, volume or image left | recorded in `results/` |

</frozen-after-approval>

## Code Map

- Spine `ARCHITECTURE-SPINE.md`: AD-1 (L55, runtime and pool sizes), Conventions "Memory budget" (L425), spike table S4 (L617), Deferred "Allocator and pool sizes" (L670).
- `spikes/s1-storage/` (story 1.5): the SQLite engine, S2 VFS copy and workload generator to reuse; `spikes/s3-tls/` (story 1.3): rustls configuration and certificates for the TLS side.
- `crates/types/src/lib.rs`: where `limits` joins `clock`.

## Tasks & Acceptance

**Execution:**
- [x] `spikes/s4-memory/`: skeleton server, load client, Dockerfile, `run.sh`, `results/`, `VERDICT.md`.
- [x] `crates/types/src/limits.rs` with the budget table and a test that the components sum under the NFR-1 ceiling.
- [x] Spec Implementation Notes; proposed spine text in the verdict.

**Acceptance Criteria:**
- Given `sh spikes/s4-memory/run.sh`, when it finishes, then it exits 0 with every stage's results written and nothing left in Docker.
- Given `sh scripts/check.sh`, when it runs, then it exits 0 with `types::limits` in place.

## Verification

**Commands:**
- `sh spikes/s4-memory/run.sh` -- expected: exit 0.
- `sh scripts/check.sh` -- expected: exit 0.

## Implementation Notes

- Result (`spikes/s4-memory/VERDICT.md`): exit rule met. Every listener, 150 idle TLS sessions and the 50 encrypted S1 reference accounts hold 81.7 MiB median RssAnon (light touch, 600 s, system allocator, 512 KiB page cache, read pool of 2), 161.5 MiB with every page cache full, 115.8 MiB with `MALLOC_ARENA_MAX=2`; idle CPU 0.000% of one core in every run. NFR-1's 256 MB is read as 256,000,000 bytes (244.1 MiB). Split: runtime and listeners 0.41 MiB, 26.8 KiB per idle TLS session, 0.61 MiB per read connection in use, up to 30 KiB of channels per account.
- Allocators (spike-only features, nothing added to the root workspace): no alternative cuts the spec-scenario median by 20% (jemalloc +3.5%, mimalloc +180%). With caches full jemalloc cuts 24.8% against default glibc, glibc capped at 2 arenas 28.3%, so the system allocator stays and no allocator entry is needed in `deferred-work.md`. The arena cap is measured at idle only; the verdict proposes a load comparison before `dist` sets it.
- Page cache: S1's 4 MiB per connection reaches 627.7 MiB with every cache full; the warm p99 of the S1 canonical reads (one connection, store in the OS cache, 24-core host) barely moves from 4 MiB to 256 KiB and stays far under NFR-6, so 512 KiB is retained, to be confirmed by the nightly NFR-6 gate on the target host.
- Spike layout: the S1 engine files are copied byte-identical from `spikes/s1-storage/src/` except `sqlite.rs` (three changes marked `S4:`). `server.rs` is the skeleton with an admin `/status` (`/proc` and glibc `mallinfo2`), `client.rs` the session client (writes its plan before connecting), `accounts.rs` the stores, pools, writer tasks and touch, `conn.rs` the bounded, cancel-safe line reader, `latency.rs` the cache-size latency check, `rssanon.sh` the reusable process-tree measurement and `gate-selftest.sh` its self-test. `run.sh` stages: build, gate, load, latency, steps, allocators, fill, clean; a full run empties `results/` first and its exit trap records `results/teardown.json`.
- `types::limits`: the memory budget and the pool, buffer and channel sizes, each constant stating whether it is measured by S4, a derived capacity, or an unmeasured share. `MEMORY_BUDGET` derives every line from the constants (TLS sessions at full buffer capacity, channels with every slot full, slack per arena, account, `global.db` and `queue.db` connections, WAL indexes, thread stacks, temporary storage, password hashes, a zero line with its reason for the embedded breached password list); the total, 241.8 MiB, is checked against the ceiling by a compile-time assertion and a test. `STORE_READ_POOL_CONNECTIONS`, `STORE_WRITE_CONNECTIONS`, `STORE_BLOCKING_THREADS` and `SQLITE_PAGE_CACHE_BYTES_PER_CONNECTION` keep the names and types story 1.10 uses.
- Review fixes (2026-12-20): process-tree sampling, usage and gone-process exits and a self-test in `rssanon.sh`; the harness waits for and asserts every planned mailbox selected, records the server's effective read connections, writes a row when sessions are lost, fails the build on a failed license check, escapes `build.json` and replaces a rerun's row; the skeleton answers NO to an unknown LOGIN, exchanges a line on the HTTP event stream at release, reads lines bounded and cancel safe, pauses after a failed accept and re-reads the last seq on a lagged broadcast. Rerun after the fixes (34 min, exit 0, nothing left in Docker): build, gate self-test, load, `full-system`, `full-system-arena2`, `fill-system-cache-512`, `fill-system-arena2-cache-512`; the other runs and the latency results are from the first full run (89 min, exit 0), with their `readers` column corrected from their own `status.json`.
- Verified 2026-12-20: spike `cargo test` 26 passed (`results/unit-tests.txt`), `cargo clippy --all-targets -- -D warnings` clean (default and `jemalloc` features), `cargo fmt` clean; gate self-test six cases pass (`results/gate-selftest.json`); `cargo test -p tabellarius-types`, clippy, fmt and doc clean. shellcheck is not in the CI image and was not run. `sh scripts/check.sh` passed before the review fixes; after them only the files' own tests were run, as the coordinator asked.
- Not done here (outside this story's files): the spine text and the `deferred-work.md` entries are proposed in the verdict for the orchestrator.

## Spec Change Log

## Review Triage Log

Iteration 0 (reviewers: blind-hunter, edge-case-hunter, verification-gap).

| # | Finding | Verdict | Evidence | Route |
|---|---------|---------|----------|-------|
| 1 | Budget lines not derived from the buffer, channel and arena constants; total checked only in tests | medium | raising a buffer leaves the test green | patch |
| 2 | `TLS_SESSION_BYTES` from barely touched buffers | medium | RssAnon counts touched pages | patch (capacity on top of measured idle) |
| 3 | No lines for `global.db`/`queue.db` connections, thread stacks, temp store, WAL index, hash working set, embedded data | medium | spine Memory budget and Embedded data rules | patch |
| 4 | 256 MB read as MiB | medium | NFR-1 wording | patch (decimal, stricter) |
| 5 | Module doc overclaims; small doc defects | low | `limits.rs` | patch |
| 6 | `rssanon.sh` ignores children, breaks on SECONDS < INTERVAL, negative CPU on exit, gate branch never run | medium | `results/runs/*/rss.json` all `limit_kib: null` | patch |
| 7 | Sampling may start before mailboxes load; unknown user selects nothing; `runs.tsv` readers wrong; `set -e` abort; deny status and JSON validity; duplicate rows | medium | `run.sh`, `server.rs` | patch |
| 8 | `check_alive` no-op on HTTP; `MAX_LINE` not enforced while reading; accept spin; `Lagged` sends 0; partial IDLE line lost | low | skeleton | patch |
| 9 | Verdict overstates the arena cap and 512 KiB evidence; table description; build.json provenance | medium | review reading of VERDICT.md | patch |
| 10 | Developer-only inputs (zero runs, readers, cache, accounts), admin timeout, reader drop guard, idle-timeout guard, BuildKit cache | low | not on the measured path | reject |
| 11 | Spine and `deferred-work.md` not updated | false | orchestrator's step | reject |
