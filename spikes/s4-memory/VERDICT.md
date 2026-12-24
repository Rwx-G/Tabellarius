# Spike S4 verdict: idle memory skeleton and budget table

Author: Romain G. Date: 2026-12-20. Story 1.6, amends AD-1 sizes and fills
the memory budget convention (`types::limits`).

Units: MiB and KiB are binary. The NFR-1 ceiling, "256 MB", is read in
decimal (256,000,000 bytes, 244.1 MiB), the stricter reading.

## Result

**Exit rule met.** With every listener, 150 idle TLS sessions and 50
encrypted reference accounts open, the skeleton holds **81.7 MiB median
RssAnon** (peak 81.7 MiB, 600 samples) with the system allocator, the AD-1
runtime sizes and 512 KiB of SQLite page cache per connection. With every
page cache filled to its ceiling it holds 161.5 MiB with glibc's default
arenas and 115.8 MiB with `MALLOC_ARENA_MAX=2`. Idle CPU is 0.000% of one
core in every run (NFR-3 allows 2%).

Exit rule (spine, spike table): "All listeners, 150 TLS sessions, 50
accounts under 256 MB anonymous memory; budget table filled".

| Criterion | Status | Evidence |
| --- | --- | --- |
| Every listener open (25, 465, 587, 143, 993, 80, 443, loopback admin) | met: every listener binds before the server reports ready | `results/runs/*/status.json` (`tls_sessions_open_by_port`), `results/runs/*/server.log` |
| 150 TLS sessions alive for the whole window | met in every run, none lost | `results/runs/*/client.json` |
| 50 accounts open on the S1 engine, encryption on, every IMAP session's mailbox selected | met | `results/load.json`, `results/runs/*/status.json`, `results/runs/*/plan.json` |
| Under 244.1 MiB RssAnon, retained allocator and sizes | met: 81.7 MiB idle, 161.5 MiB caches full (115.8 MiB with 2 arenas) | `results/runs.tsv` |
| Idle CPU under 2% of one core | met: 0.000% | `results/runs/*/rss.json` |
| Budget table filled | met: 241.8 MiB of 244.1 | `crates/types/src/limits.rs` |
| Allocator rule applied | system allocator kept | below |

## What was measured

- **Process.** `s4-memory serve`: one multi-thread Tokio runtime with
  `min(cores, 4)` workers (4 here), 16 blocking threads, a 2-permit hash
  semaphore. SMTP on 25 and 587 (STARTTLS) and 465 (implicit), IMAP on 143
  (STARTTLS) and 993 (implicit), HTTP on 80 and 443 (implicit), an admin
  listener on loopback. TLS is the S3 configuration: rustls 0.23.48 on
  aws-lc-rs 1.19.0, TLS 1.3 then 1.2, X25519MLKEM768 first. STARTTLS
  drops any bytes buffered before the handshake (AD-15). Each session has
  an 8 KiB read buffer and an 8 KiB write buffer; a line is read at most
  8 KiB at a time, and a line partly read when a notification interrupts
  the read is kept.
- **Accounts.** The S1 reference load: 50 accounts of 10,000 to 50,000
  messages (1,519,984 messages, 141.6 GiB of mail represented), 4.03 GiB
  of encrypted stores on the S1 engine (SQLite 3.54.1 with FTS5 through the
  S2 VFS, AES-256-GCM-SIV pages). Blobs are never materialized; the stores
  hold metadata and the FTS index only. Each account has one write
  connection, a read pool of 2 connections, a writer task behind a
  submission channel of depth 32, and a broadcast event channel of depth
  64. `global.db` and `queue.db` are not part of the skeleton; the budget
  counts them.
- **Sessions.** A separate client container opens 150 TLS sessions spread
  evenly over the six TLS ports. Each SMTP session sits after EHLO, each
  IMAP session logs in to its own account, selects INBOX (the session keeps
  the mailbox's UID map) and enters IDLE, each HTTP session holds an event
  stream for its account. In runs without stores, IMAP sessions stay
  unauthenticated after the greeting (the server answers NO to an unknown
  user). Every session negotiated TLS 1.3 with X25519MLKEM768. At release
  the client checks that each session answers: SMTP NOOP, IMAP DONE (or
  NOOP when not logged in), and a line on the event stream answered by a
  comment.
- **Touch.** Before the window opens, the light touch puts each account in
  ordinary use: each read connection lists the 50 newest INBOX messages,
  asks for changes since a recent state and runs one search; the writer
  updates one message's keywords. The fill touch pushes every page cache
  to its ceiling: each read connection lists the whole INBOX, reads every
  change and runs every search word; the writer updates 2,000 messages.
- **Method.** `rssanon.sh PID SECONDS` sums `RssAnon` from
  `/proc/P/status` over the process and its live descendants every second,
  and reads CPU from `utime + stime + cutime + cstime` in `/proc/PID/stat`
  over the same wall time; it prints median, peak, mean and CPU as JSON.
  The harness starts the window only once every session is up and every
  IMAP session of the client's plan has its mailbox selected, then waits
  a 60 s warm-up. The spec scenario (light touch, every component) and
  each allocator run 600 s; the component steps and the fill runs 180 s.
  Every series was flat (median equal to peak) except one, noted below.
  The admin `/status` endpoint adds `/proc` and glibc `mallinfo2`
  counters.

## Per-component split (system allocator, light touch)

Four steps of 180 s, each a separate run adding one component to the
previous one, then the full scenario (the `full-system` run, 600 s) as the
fifth.

| Step | Components | Read connections per account | Median RssAnon | Added |
| --- | --- | --- | --- | --- |
| 1 | runtime and listeners, no session | 0 | 0.41 MiB | 0.41 MiB |
| 2 | + 150 idle TLS sessions | 0 | 4.34 MiB | 3.93 MiB (26.8 KiB per session) |
| 3 | + 50 stores, writer and 1 read connection each, mailboxes selected | 1 | 49.96 MiB | 45.62 MiB (3.36 MiB of UID maps) |
| 4 | + the second read connection of each pool | 2 | 80.26 MiB | 30.30 MiB (0.61 MiB per connection) |
| 5 | + writer tasks and channels (`full-system`, 600 s) | 2 | 81.73 MiB | 1.47 MiB (30 KiB per account) |

Two runs of the same full scenario (before and after the harness fixes)
gave 80.96 and 81.73 MiB, so the step 5 difference is within run-to-run
noise.

## Allocators

Built from the same source with `#[global_allocator]` behind a spike-only
feature; mimalloc and jemalloc replace `malloc` for SQLite and aws-lc too
(glibc `mallinfo2` reports empty arenas under both).

| Allocator | Light, median (600 s) | vs system | Caches full, median (180 s) | vs system |
| --- | --- | --- | --- | --- |
| glibc 2.36 (system) | 81.73 MiB | | 161.51 MiB | |
| glibc, `MALLOC_ARENA_MAX=2` | 79.68 MiB | -2.5% | 115.82 MiB | -28.3% |
| jemalloc 5.3.0 (tikv-jemallocator 0.6.1) | 84.55 MiB | +3.5% | 121.45 MiB | -24.8% |
| mimalloc 3.3.2 (mimalloc 0.1.52) | 228.86 MiB | +180.0% | 237.45 MiB (peak 242.74) | +47.0% |

CPU was 0.000% of one core in every run, so "at equal CPU" holds.

**Retained: the system allocator.** In the spec scenario no alternative
cuts the median by 20%. With the caches full and the server idle, jemalloc
cuts 24.8% against glibc's default arena count, but capping glibc at 2
arenas cuts more (28.3%) without a new dependency: glibc then holds
22.2 MiB free in its arenas instead of 78.0 MiB, for the same 93.2 MiB in
use. No alternative allocator is proposed, so no owner decision is needed
and nothing goes in `deferred-work.md` for an allocator. mimalloc's default
configuration keeps far more memory resident; its purge options were not
tuned (not investigated further, since it already loses at the default).

`MALLOC_ARENA_MAX=2` is measured at idle only. Two arenas serialize more
allocations across the 4 workers and 16 blocking threads; no run measured
it under load, so the proposal is to compare throughput and latency under
load before `dist` sets it (`types::limits::GLIBC_MALLOC_ARENAS` holds the
value the budget assumes).

Compared since, on the real binary (story 2.14, 2026-12-23): the cap has a
cost under load, which the owner accepted, and `dist` sets it. The figures
are in `docs/testing.md`, under "Tests of port 25".

## Page cache size and NFR-6

S1 ran 4 MiB of page cache per connection. With every cache full that is
the dominant cost:

| Cache per connection | Caches full, glibc default arenas |
| --- | --- |
| 4,096 KiB | 627.71 MiB (over NFR-1) |
| 1,024 KiB | 208.74 MiB |
| 512 KiB | 161.51 MiB (115.82 MiB with 2 arenas) |

The warm p99 of the S1 canonical reads (1,000 reads per kind,
`results/latency.json`) on the 50,000-message account, through one
connection, with the store in the OS page cache, on a 24-core host, barely
moves across cache sizes, and every read stays far under NFR-6:

| Read (target) | 4,096 KiB | 1,024 KiB | 512 KiB | 256 KiB |
| --- | --- | --- | --- | --- |
| list a UID range (100 ms) | 0.40 ms | 0.51 ms | 0.47 ms | 0.49 ms |
| changes since (50 ms) | 2.10 ms | 3.00 ms | 3.38 ms | 3.67 ms |
| one word (200 ms) | 1.62 ms | 1.64 ms | 1.70 ms | 1.65 ms |
| two words (200 ms) | 2.14 ms | 2.24 ms | 2.15 ms | 2.25 ms |
| phrase (200 ms) | 18.09 ms | 18.22 ms | 18.37 ms | 18.35 ms |
| sender and word (200 ms) | 0.66 ms | 0.68 ms | 0.69 ms | 0.71 ms |

**Retained: 512 KiB per connection and 2 read connections per pool.**
1,024 KiB does not fit the budget once the components the skeleton lacks
are counted. 256 KiB would free 39 MiB of budget, but resync is the one
read that grows as the cache shrinks (SM-C3: NFR-1 is not met by starving
NFR-6). This evidence does not cover a cold OS cache, concurrent readers
or a small host; the nightly NFR-6 gate on the target host must confirm
512 KiB.

## Budget table

`crates/types/src/limits.rs` holds every size as a named constant whose
doc comment says whether it is measured by S4, a capacity derived from
other constants, or a share of the headroom S4 could not measure.
`MEMORY_BUDGET` derives each line from those constants, and a
compile-time assertion keeps the total under the ceiling, so raising a
buffer, a channel depth, a pool size or the arena cap past the ceiling
breaks the build. The reference load counts every session holding the
largest mailbox, every cache full and every buffer at capacity.

| Line | Budget | Basis |
| --- | --- | --- |
| process baseline | 8.00 MiB | measured 0.4 MiB; share for the real binary |
| runtime thread stacks | 10.00 MiB | share: 512 KiB touched per worker and blocking thread |
| TLS sessions | 11.57 MiB | measured 27 KiB idle, plus both session buffers and one full TLS record each way |
| selected mailboxes | 28.61 MiB | measured 4 bytes per message, largest mailbox per session |
| SQLite page caches | 78.00 MiB | 512 KiB per connection, account, global and queue databases |
| SQLite connections | 12.19 MiB | measured 70 KiB per connection, budgeted 80 KiB |
| WAL indexes | 3.25 MiB | capacity: two 32 KiB wal-index blocks per database |
| SQLite temporary storage | 4.00 MiB | share (`SQLITE_TEMP_STORE=3`) |
| writer tasks and channels | 2.15 MiB | measured up to 30 KiB per account, plus every slot full |
| password hashes | 38.00 MiB | capacity: 2 concurrent argon2id at the FR-17 19 MiB |
| moka caches | 8.00 MiB | share |
| in-flight message bytes | 6.00 MiB | share |
| sandbox children | 8.00 MiB | share |
| embedded breached password list | 0 | read in place from the binary: file-backed, RssFile not RssAnon |
| allocator slack | 24.00 MiB | measured 22.2 MiB free across 2 arenas, 12 MiB per arena |
| **Total** | **241.77 MiB** | of 244.14 MiB (256 MB) |

The budget is nearly full: the shares S4 could not measure are small, and
a crate that needs more must take it from another line. The largest
levers, if one is needed: a page cache of 256 KiB (39 MiB, after the
nightly NFR-6 gate), sharing one UID map per selected mailbox across
sessions (up to 28 MiB at the reference load), or one concurrent password
hash (19 MiB, against the NFR-2 sign-in flood).

## Reuse by the nightly NFR-1 gate

Story 3.8 moved both scripts to `scripts/`, where the `memory` tier of
`scripts/check.sh` runs them.

`rssanon.sh` takes the server's PID and a duration and needs only `/proc`,
`awk` and POSIX `sh`. It sums the process tree, so sandbox children count.
With `RSSANON_LIMIT_KIB` set it exits 1 when the peak is over the limit; it
exits 2 when the process is gone before the end and 64 on a usage error
(including a window shorter than the interval); `RSSANON_SERIES` saves the
samples. `gate-selftest.sh` (the `gate` stage, `results/gate-selftest.json`)
checks each of those behaviours on a tree of `sleep` processes. The gate
starts `tabellarius serve` with the reference load, waits until the
sessions are up and warm, and runs
`RSSANON_LIMIT_KIB=250000 sh rssanon.sh "$(pidof tabellarius)" 600`
(250,000 KiB = 256,000,000 bytes). `run.sh`'s `measure` function is the
worked example.

## Caveats

- Docker Desktop on WSL2 (kernel 6.18), Intel Core Ultra 9 285K with 24
  cores visible, so the runtime had its 4 workers; a host with fewer cores
  runs fewer workers (not measured).
- The skeleton has no background jobs, logging, metrics registry,
  directory, spam tables, `global.db`, `queue.db` or sandbox children;
  their memory is budgeted, not measured. The nightly gate on the real
  binary is the measurement that counts.
- SMTP sessions are held idle for the whole window to count their TLS
  cost; the real server times them out after 5 minutes, so the run
  overstates SMTP.
- One fill run (mimalloc) grew during its window; all others were flat.
- `mallinfo2` counts only glibc's own arenas, so its in-use figure is empty
  under jemalloc and mimalloc.
- The fill touch represents an account used across its whole history; with
  AD-3's 5-minute idle close, real read connections drop their caches far
  sooner.

## Runs and reruns

The full run (`sh run.sh`, 89 minutes, exit 0, nothing left in Docker)
produced every result. After review fixes to the harness and the skeleton
(process-tree sampling, the selected-mailbox wait, LOGIN of an unknown
user, bounded and cancel-safe line reads, the HTTP liveness exchange), the
runs those fixes could change were rerun with
`ALLOCATORS="system system-arena2" FILL_CACHES="" sh run.sh build gate load allocators fill clean`
(34 minutes, exit 0, `results/teardown.json` clean): `full-system`,
`full-system-arena2`, `fill-system-cache-512`,
`fill-system-arena2-cache-512` and the gate self-test. The load stage
rebuilt the same 50 accounts (`results/load.json`). `results/build.json`,
`results/environment.json` and `results/unit-tests.txt` come from that
rerun's build. The other runs (the four steps, jemalloc, mimalloc, the
4,096 and 1,024 KiB fills) and `results/latency.json` are from the full
run; their `readers` column in `runs.tsv` was corrected from each run's
own `status.json` (the server's effective read connections).

## Dependencies

mimalloc 0.1.52 (libmimalloc-sys 0.1.49, C mimalloc v3) and
tikv-jemallocator 0.6.1 are pinned in the spike's own workspace only,
behind features; nothing is added to the root workspace. The spike graph
(69 crates) passes `cargo deny check licenses` against the root
`deny.toml`, and the build stage fails if it does not
(`results/build.json`).

## Proposed spine text (for the architecture owner)

- **AD-1, rule:** replace "Initial sizes (`min(cores, 4)` workers, 16
  blocking threads, 2 concurrent hashes) are amended by S4." with "Sizes
  (`min(cores, 4)` workers, 16 blocking threads, 2 concurrent hashes,
  confirmed by S4) live in `types::limits`; the process runs on glibc
  malloc (S4), with `MALLOC_ARENA_MAX=2` once a load comparison confirms
  it."
- **Spike table, S4 row:** exit unchanged; result "met 2026-12-20: 82 MiB
  idle, 116 MiB with every page cache full and 2 malloc arenas".
- **Deferred, replace "Allocator and pool sizes: S4." with:** "**S4 result
  (2026-12-20, idle memory):** with every listener, 150 idle TLS sessions
  and the 50 encrypted reference accounts open, the skeleton holds 82 MiB
  RssAnon median (NFR-1: 256 MB, read as 256,000,000 bytes) at 0% idle CPU
  (NFR-3), 162 MiB with every page cache full, 116 MiB with
  `MALLOC_ARENA_MAX=2`. Split: runtime and listeners 0.4 MiB, 27 KiB per
  idle TLS session, 0.6 MiB per read connection in use, up to 30 KiB of
  channels per account. The system allocator stays (jemalloc 25% less than
  glibc's default arenas once caches fill, 2 arenas 28% less, mimalloc 47%
  more). SQLite page cache 512 KiB per connection (4 MiB put the load at
  628 MiB; warm NFR-6 reads on one connection unchanged from 4 MiB to
  256 KiB), read pool of 2. The budget table is
  `types::limits::MEMORY_BUDGET` (241.8 MiB of 244.1); `rssanon.sh` is the
  nightly NFR-1 method. Evidence: `spikes/s4-memory/VERDICT.md`."

## Proposed deferred-work entries (for the orchestrator)

- Compare throughput and latency under load with and without
  `MALLOC_ARENA_MAX=2` on the real binary; only then set it in the systemd
  unit (`dist`) and the e2e image, from
  `types::limits::GLIBC_MALLOC_ARENAS`.
- The nightly NFR-6 gate on the target host checks the 512 KiB page cache
  (`types::limits::SQLITE_PAGE_CACHE_BYTES_PER_CONNECTION`) with a cold OS
  cache and concurrent readers.
- Remove the spike code under `spikes/s4-memory/` (keep `VERDICT.md`,
  `rssanon.sh` and `gate-selftest.sh` until the nightly NFR-1 gate takes
  them, and `results/`) in the commit after the first one.

## Running it

`sh spikes/s4-memory/run.sh` runs every stage (build, gate, load, latency,
steps, allocators, fill) in about 90 minutes and removes every `s4` Docker
object on exit; `sh run.sh STAGE...` runs the named stages, and a rerun
replaces its run's line in `runs.tsv`. Knobs (accounts, sessions, cache
sizes, durations, allocators) are environment variables listed at the top
of `run.sh`.
