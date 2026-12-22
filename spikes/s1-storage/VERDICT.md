# Spike S1 verdict: storage engine, with encryption on

Author: Romain G. Date: 2026-12-20. Story 1.5, decides the storage engine
behind AD-3, AD-9 and AD-21.

## Result

**SQLite + FTS5 stays.** With the S2 page cipher on, SQLite meets every
deciding target with a wide margin: 24 MiB of anonymous memory for the 50
reference accounts open (NFR-1, 256 MiB), 13 MiB peak while importing
100,000 messages and 10 GB (NFR-2, 1 GiB), every canonical query under its
NFR-6 target warm and cold, 1,000 forced kills without a lost acknowledged
write or a failed integrity check (NFR-11), and no acknowledged write lost
over the LazyFS power cuts (NFR-12). redb + tantivy, with equivalent
encryption, also meets the targets, so the exit rule keeps SQLite; it is
behind SQLite on idle memory, append latency, recovery time, crash
behaviour on a full disk, query-layer code size and dependency count.

Exit rule (spec): "SQLite stays unless it misses NFR-1, NFR-2 or NFR-6 warm
and cold while redb + tantivy meets them; neither meeting them goes to the
owner (FR-60)". SQLite misses none of them, so no owner decision is needed.

| Matrix row | Target | SQLite + FTS5 (S2 VFS) | redb + tantivy | Evidence |
| --- | --- | --- | --- | --- |
| Sentinels | no sentinel in any persisted file | met: no hit, every page and WAL frame authenticates | met: no hit, every block and index file authenticates | `sentinels.json` |
| NFR-15 replay | dump equal | met, onto both engines | met, onto both engines | `replay.json` |
| NFR-1 idle, 50 accounts, 10 min | 256 MiB | met, 24.4 MiB measured with nearly empty page caches; the configured ceiling is 50 accounts x 4 MiB read cache = 200 MiB of 256 MiB, sizing handed to S4 | met, 144.1 MiB (265.6 MiB while the write handles are open) | `idle-*.json` |
| NFR-2 import, 100,000 messages, 10 GB | 1 GiB | met, 13.3 MiB peak | met, 64.1 MiB peak | `import-*.json` |
| NFR-6 warm, p99 | 50 ms resync, 200 ms search | met: resync 2.1 ms, worst search 14.2 ms (phrase) | met: resync 5.8 ms, worst search 7.3 ms (phrase) | `latency-*.json` |
| NFR-6 cold, p99 of first access | 500 ms search | met: worst search 73.1 ms (phrase) | met: worst search 28.5 ms (phrase) | `latency-*.json` |
| NFR-11 kills | 1,000, none failing | met, 1,000 of 1,000, every full-volume check passing while the volume is still full | met under the rule "passes once space is freed": 1,000 of 1,000, but 25 of the 200 full-volume checks failed first, while the volume was full | `kills-*.json`, `kills-*.jsonl` |
| NFR-11 recovery, 5 GB account | reported | 11 ms median, 35 ms max, cold | 262 ms median, 356 ms max, cold (81 / 127 ms with quick repair) | `recovery-*.json` |
| NFR-12 power loss | every acknowledged write present | met on the 100 of 100 power cuts that followed at least one acknowledgement, 7,431 acknowledged submissions, none lost | met on the 72 of 100 power cuts that followed at least one acknowledgement, 163 acknowledged submissions, none lost | `powerloss-*.json` |
| Query-layer code size | reported | 556 lines | 844 lines | `codesize.json` |

`results/` holds the evidence of one full run of
`sh spikes/s1-storage/run.sh` (empty stores, results emptied once the build
succeeds, Docker volumes and image removed at the end), after which the
stages touched by the review fixes were rerun on their own: `build`,
`sentinels`, `codesize`, `recovery` (on a freshly loaded account 0),
`powerloss`, and the `kills` summary recomputed from the unchanged
`kills-*.jsonl`. `build.json` holds the crate versions and licenses and the
root `deny.toml` license check with its exit status; then
`unit-tests.txt`, `environment.json`, and one file per stage and engine. Host: Intel Core Ultra 9 285K, 24 threads, 46 GiB, Docker Desktop
on WSL2 (kernel 6.18), stores on an ext4 named volume.

## What was built

One store API slice, written twice behind one trait (`src/model.rs`), which
is also the canonical query set: append a message with its metadata and
index rows; set keywords; add and remove a mailbox membership; list a
mailbox by UID range; changes since a `seq`; full-text query (one word, two
words AND, phrase, a From token AND a word). The op semantics, the op
encoding and the logical dump are shared code, so the two engines differ
only in storage and query code.

- **SQLite + FTS5** (`src/sqlite.rs`): rusqlite 0.43.0 bundled (SQLite
  3.54.1, `SQLITE_TEMP_STORE=3`), libsqlite3-sys 0.40.0, one `account.db`
  per account in WAL mode, `synchronous = FULL`, 4 MiB page cache per
  connection, one reader and one writer connection. The index is a
  contentless FTS5 table (`contentless_delete=1`) whose rowid is the message
  id. Pages are sealed by the S2 VFS, copied from `spikes/s2-pages/`
  (`page.rs`, `shim.rs`, `json.rs` unchanged; `vfs.rs` without one unit
  test that needs the S2 harness): AES-256-GCM-SIV, random nonce, 32
  reserved bytes, WAL only.
- **redb + tantivy** (`src/redbtan.rs`): redb 5.0.1 for metadata,
  memberships, their secondary indexes and the op log (one `account.redb`,
  4 MiB cache, `Durability::Immediate`); tantivy 0.27.0 for the index (one
  document per message, an `id` fast field, four text fields with
  positions, nothing stored; one indexing thread, 32 MB budget). Both were
  the latest releases on 2026-12-20; their licenses (MIT OR Apache-2.0,
  MIT) pass the root `deny.toml` (`build.json`).
- **Equivalent encryption for redb + tantivy**, same key scheme as S2
  (per-account DEK, HKDF-SHA-256 working keys with a label, database and
  generation, AES-256-GCM-SIV through aws-lc-rs 1.19.0, random 96-bit nonce,
  a 32-byte trailer of tag, nonce, format and generation, associated data
  binding the position):
  - `src/enc_redb.rs`, a redb `StorageBackend`: every 4 KiB block sealed in
    its own slot. Block 0 (redb's header and its two commit slots) is kept
    in two copies written alternately between syncs, with a counter, so a
    torn header write falls back to the last synced header the way a torn
    sector does for redb on a plain file; a sealed block is all or nothing,
    so a single copy would lose both commit slots at once.
  - `src/enc_tantivy.rs`, a tantivy `Directory`: every file (segments,
    `meta.json`, `.managed.json`) cut into 4 KiB chunks, each sealed with
    the file name, the chunk index and a last-chunk flag as associated data,
    so chunks cannot move and a file cut at a chunk boundary fails.
    `atomic_write` goes through a temporary file, fsync, rename and a
    directory fsync. tantivy cannot memory-map ciphertext, so the directory
    decrypts into heap memory: what tantivy keeps per segment (term
    dictionary, fast fields, norms) is anonymous memory, which is most of
    redb + tantivy's idle figure.
- **Op log** (NFR-15): every committed change appends a deterministic op in
  the same transaction (SQLite: same transaction; redb: same write
  transaction). Replay regenerates index rows from the op (AD-17).
- **Two engines, one acknowledgement** (redb + tantivy only): redb commits
  first (op log and metadata durable), then tantivy commits with the last
  indexed `seq` as its payload, and only then is the submission
  acknowledged. Opening a writer catches the index up from the op log, so a
  crash between the two commits loses nothing. SQLite needs none of this:
  the index rows are in the same transaction.

### Reference load and indexed text

Deterministic from one seed (`src/workload.rs`): 50 accounts, account 0
with 50,000 messages and accounts 1 to 49 spread evenly from 10,000 to
50,000, 1,519,984 messages in all; message size log-normal with median 75 KB and mean about
100 KB (152 GB of mail represented; account 0 alone is 4.98 GB, the "5 GB
account" of NFR-11); 10 mailboxes, keywords, a Zipf vocabulary of 50,000
words, Zipf correspondents; after the bulk load each account gets one tail
operation per ten messages (keyword changes, copies, expunges), so resync
has something to return.

Message bodies are blobs outside the engines (AD-4): the engines hold
metadata and the index of the indexed text only, and blobs are written to
disk only by the NFR-2 import (AES-256-GCM in 64 KiB chunks, HMAC-SHA-256
blob id, temp file, fsync, rename, directory fsync before the commit, the
AD-8 order). **Indexed text per message:** subject, From, To, and a
plain-text body of median 2 KB (log-normal, mean 3.3 KB, capped at the
message size and at 1 MB as FR-62 caps it); 5.0 GB of indexed text over the
reference load. Why 2 KB: a 75 KB median message is mostly attachments and
the HTML alternative; what search indexes is the decoded text part (AD-21:
attachment content is FR-97, filled asynchronously and not part of
delivery), and a typical mail text part is one to a few KB. The long tail
of the log-normal keeps the occasional 50 to 500 KB text body (newsletters,
long threads).

## Measurements

### Sentinels (encryption equivalence)

Each engine stores 205 messages, five of them carrying a metadata sentinel
(subject and From) and an index-only sentinel (body text). The scan reads
every file of the store while it is open and after it is closed (SQLite
also after a checkpoint). Two checks per store: the literal scan finds no
sentinel, and every byte of every file lies in a sealed unit that
authenticates under the account key (SQLite: every page of `account.db`
and every WAL frame page; redb: both header copies and every block;
tantivy: every chunk of every file). The five sentinel messages are found
by search in every store, so the sentinels were really indexed.

The plain controls (same code, no cipher) show that the scans can fail:
SQLite plain has both sentinels in the WAL and then in the database, and
every page fails to authenticate; redb + tantivy plain has the metadata
sentinel in `account.redb`, and the redb file and every non-empty index
file fail the sealed-layout check. tantivy's term
dictionary is an FST that shares prefixes and suffixes across terms, so a
literal scan cannot find the index sentinel even in a plain index; for
tantivy the structural check (every chunk authenticates) is the proof, not
the literal scan.

### NFR-15 replay

A source store per engine gets a bulk load of 2,000 messages and 400 mixed
client batches (3,825 ops). Its op log replayed onto an empty store gives
an equal logical dump (every mailbox, message, membership, vanished entry
and op, hashed) and equal results for 40 full-text queries, for all four
combinations: SQLite onto SQLite, SQLite onto redb + tantivy and back,
redb + tantivy onto itself. The two engines fed the same intents also hold
equal dumps and return identical search results, so the comparison is
between equivalent stores. Every kill set in NFR-11 also ends with a
replay check (10 per engine, all equal).

### NFR-1 idle memory

One process per engine opens the 50 reference accounts, reads each (a UID
range and a search), writes once to each (keywords), keeps the write
handles for 2 minutes, then closes them (AD-3: per-account handles close
after 5 idle minutes; an idle session keeps a read connection) and samples
`RssAnon` every 5 seconds for 10 minutes.

| | SQLite | redb + tantivy |
| --- | --- | --- |
| Before opening | 0.4 MiB | 0.4 MiB |
| Read handles open, write handles open | 24.4 MiB | 265.6 MiB |
| Idle (read handles only), max over 10 min | 24.4 MiB | 144.1 MiB |

SQLite's figure is its two connections' page caches (bounded at 4 MiB
each) and schema. redb + tantivy's idle figure is mostly the decrypted
tantivy segment data held per open index (no mmap with ciphertext on
disk); while the write handles are open, the 50 tantivy `IndexWriter`s and
their threads take it past 256 MiB. Under AD-3's idle rule both meet NFR-1,
redb + tantivy with 56 % of the budget used by storage alone, against
10 % for SQLite. The S4 budget table has to hold listeners, TLS sessions
and the allocator on top.

### NFR-2 import memory

A synthetic account of 100,000 messages and 10.0 GB (10,007,158,477 bytes
of messages, sealed blobs on disk), imported into an empty store on one
core (`--cpus 1`, as NFR-3 bounds the importer) in batches of 200, each
blob sealed, fsynced and renamed, the blob directories fsynced, then the
batch committed. `RssAnon` every 100 ms.

| | SQLite | redb + tantivy |
| --- | --- | --- |
| Peak | 13.3 MiB | 64.1 MiB |
| Duration | 238 s | 378 s |
| Store after import (metadata and index) | 279 MB | 187 MB |

### NFR-6 latency on the 50,000-message account

On a copy of account 0. Warm: one open store, 1,000 timed runs of each
kind after a warm-up. Cold: 100 runs of each kind, each after every handle
is closed and every store file is fsynced and evicted from the page cache
with `posix_fadvise(POSIX_FADV_DONTNEED)`; `mincore` confirms 0 % of the
store pages resident before every cold run; the time is open plus the first
operation. Queries: UID ranges of 1,000 in INBOX; resync from 10 to 5,000
changes back (log-uniform); words drawn log-uniformly over frequency ranks
5 to 20,000; phrases taken from real messages; From tokens of the
account's frequent correspondents.

p99 in milliseconds (warm / cold):

| Query | Target warm / cold | SQLite | redb + tantivy |
| --- | --- | --- | --- |
| Changes since (resync) | 50 / none stated | 2.1 / 77.0 | 5.8 / 84.7 |
| List UID range (Webmail list, MVP-B) | 100 / 500 | 0.5 / 9.4 | 0.7 / 24.2 |
| Search: one word | 200 / 500 | 1.6 / 19.1 | 0.6 / 19.5 |
| Search: two words AND | 200 / 500 | 2.2 / 28.1 | 0.8 / 19.8 |
| Search: phrase | 200 / 500 | 14.2 / 73.1 | 7.3 / 28.5 |
| Search: From token AND word | 200 / 500 | 0.7 / 17.5 | 0.3 / 20.8 |
| Append one message | none | 14.6 / 47.5 | 123.9 / 62.5 |
| Set keywords | none | 3.7 / 7.8 | 1.9 / 31.2 |
| Add membership | none | 3.4 / 6.4 | 1.8 / 27.1 |
| Remove membership | none | 3.5 / 5.9 | 1.4 / 25.3 |

Both engines meet every NFR-6 target by a factor of 6 or more. NFR-6 gives
resync a single 50 ms target and a first-access target only to search; the
cold resync p99 of both engines (77 and 85 ms) comes from the resyncs that
return thousands of changes from a cold cache (median 0.8 and 8.9 ms), and
is recorded, not judged. tantivy searches faster warm; SQLite opens faster
cold (open p99 under 1 ms against about 11 ms: tantivy reads and decrypts
every segment's dictionary and fast fields at open). An append on redb + tantivy costs a
tantivy commit (new segment files, fsyncs, `meta.json`), 47 ms median and
124 ms p99 warm, against 1.2 and 14.6 ms on SQLite; that is the delivery
path.

### NFR-11 forced kills

Per engine, 1,000 SIGKILLs at a random moment (5 to 400 ms after the
writer process starts, so kills land in opening, index catch-up and mixed
writes: appends, keyword changes, copies, expunges). After each, the parent
opens the store and checks: the integrity check passes (SQLite
`integrity_check` and the FTS5 `integrity-check`; redb `check_integrity`
and tantivy's checksum validation), the last acknowledged `seq` is present,
and messages, logged appends and index documents agree. Stores start fresh
every 100 kills; each set ends with a replay check. The last 200 kills run
on a 768 MiB volume filled before each kill to leave 0 to 4 MiB free; the
check runs once while the volume is still full and once after the filler is
removed.

| | SQLite | redb + tantivy |
| --- | --- | --- |
| Kills passing | 1,000 of 1,000 | 1,000 of 1,000 |
| Kills after at least one acknowledgement | 920 | 757 |
| Acknowledged submissions in all | 46,088 | 4,645 |
| Full-volume kills where the writer hit ENOSPC | 189 of 200 | 44 of 200 |
| Full-volume checks passing before space is freed | 200 of 200 | 175 of 200 |
| Replay checks | 10 of 10 | 10 of 10 |

No acknowledged write was lost and no store failed its integrity check, on
either engine. The 25 redb + tantivy checks that fail while the volume is
full fail because finishing recovery needs to write: the tantivy index
behind the op log must be caught up (new segment files) before the store
can serve search, and tantivy reports ENOSPC or a killed index writer. They
pass once space is freed. SQLite opens, checks and serves on a full volume.

### NFR-11 recovery time on the 5 GB account

Account 0 (50,000 messages, 4.98 GB of mail; its store holds 141 MB on
SQLite, 103 MB on redb + tantivy): 20 runs per engine, each a SIGKILL 0.5
to 3 s into mixed writes after the writer is ready, then the time from
open to ready: open, write handles (redb repair, tantivy catch-up), first
resync. Half the runs evict the store from the page cache first (a restart
after a crash), half do not. redb runs twice: with its default repair
after an unclean shutdown (it walks the whole database) and with
quick-repair commits (the allocator state saved at every commit).

| Recovery to ready, ms (median / max of 10) | SQLite | redb + tantivy, default | redb + tantivy, quick repair |
| --- | --- | --- | --- |
| Page cache evicted | 11.2 / 34.9 | 262.2 / 356.0 | 81.2 / 127.1 |
| Page cache warm | 9.3 / 13.6 | 93.7 / 133.8 | 60.6 / 71.0 |

Every run had its writer ready and at least one acknowledgement before the
kill (249 to 1,017 on SQLite, 10 to 57 on redb + tantivy; a run without
either is a harness error), and every run passed the NFR-11 checks
afterwards. The full integrity check is a test tool, not part of recovery:
up to 3.3 s on SQLite (`integrity_check` plus the FTS5 check over the whole
account), up to 0.4 s on redb + tantivy. These figures come from a rerun
while other projects' containers shared the host.

### NFR-12 power loss

LazyFS 0.3.1 (a FUSE file system that holds written data in its own cache
until fsync, and drops what was not synced on the `clear-cache` command),
built in the spike image from its pinned release tarball and run in a
privileged container: the host provides `/dev/fuse`, so NFR-12 is not
pending. Each run starts the writer on a store under the LazyFS mount,
SIGKILLs it 0.1 to 1 s after it is ready (the machine stops), drops every
unsynced write (the power cut), then opens the store through the mount and
applies the NFR-11 checks. A writer that never gets ready or a
`clear-cache` that fails stops the stage as a harness error; none did. A
cut that lands before the first acknowledgement tests nothing about
acknowledged writes, so the NFR-12 claim rests on the runs with at least
one.

| | SQLite | redb + tantivy |
| --- | --- | --- |
| Power cuts | 100 | 100 |
| Power cuts after at least one acknowledgement | 100 | 72 |
| Of those, runs passing every check | 100 | 72 |
| Runs losing an acknowledged write | 0 | 0 |
| Acknowledged submissions in all | 7,431 | 163 |

Two controls per engine show the harness can see a loss. LazyFS itself: a
write fsynced before `clear-cache` stays, a write not fsynced is gone. A
negative control acknowledging before any fsync, 20 power cuts each:
SQLite with `synchronous = OFF` loses acknowledged writes in 20 of its 20
runs with acknowledgements; redb with `Durability::None` (tantivy unchanged)
loses them in 18 of its 18 runs with acknowledgements, and its 2 runs
without one fail the count check (index ahead of the store). Each control
counts as detected only when it loses an acknowledged write and hits no
harness error. redb + tantivy acknowledges few writes per run because
every acknowledged append costs a tantivy commit, whose fsyncs are slow
through FUSE.

### Query-layer code size

Non-blank, non-comment lines of Rust before the module-level test module
(`codesize.json`; an indented `#[cfg(test)]` on a single item does not end
the count):

| | SQLite + FTS5 | redb + tantivy |
| --- | --- | --- |
| Query layer (the store slice) | 556 (`sqlite.rs`) | 844 (`redbtan.rs`) |
| Encryption layer | 1,009 (S2 `vfs.rs`, `page.rs`, `shim.rs`) | 740 (`enc_redb.rs`, `enc_tantivy.rs`) |
| Normal dependencies, aws-lc-rs counted on both sides | 13 crates (rusqlite and aws-lc-rs trees) | 109 crates (redb, tantivy and aws-lc-rs trees) |

`keys.rs` (137 lines) is charged to neither side: it holds the account DEK
derivation both engines use and the chunk cipher that only `enc_redb.rs`
and `enc_tantivy.rs` use, so the redb + tantivy encryption figure is
understated by up to that much (877 with it); SQLite's page cipher is in
`page.rs`, counted. The dependency counts come from `cargo tree -e normal`
over the named crates, deduplicated.

The redb + tantivy query layer is 52 % larger: key encodings and secondary
indexes by hand, the tantivy schema, query construction and a result
collector, and the two-engine commit with its catch-up. SQLite's slice is
mostly SQL strings.

## Findings for production

These hold for the `store`, `vfs` and `search` stories whichever engine
had won, and they are what the spike learned beyond the targets.

1. **SQLite keeps AD-3, AD-9 and AD-21 as written.** No change to the
   engine decision, the S2 VFS or the `vfs` crate boundary.
2. **Resync from a cold cache is the slowest canonical query** on both
   engines (p99 77 ms cold for SQLite, for resyncs returning thousands of
   changes). NFR-6 does not set a cold target for it; the spike does not
   show which part of the query dominates, so a later load test that cares
   should profile it before changing the schema.
3. **Phrase search is the slowest search** on SQLite (p99 14 ms warm, 73
   ms cold), far under its targets.
4. **SQLite's idle memory is the page caches**: 4 MiB per connection is a
   ceiling, not a cost, and S4 can size it per account.
5. A second engine for the index would have required an ordering rule
   between two commits and a catch-up at every writer start; SQLite's
   single transaction for message, op and index rows (AD-17) is simpler and
   behaves better on a full disk.

## Dependencies

Added for the spike only, none for production: redb 5.0.1 and tantivy
0.27.0 (the spine's named alternative) and their trees; no other runtime
dependency. LazyFS 0.3.1 (MIT) and its two build-time sources are built in
the spike image from SHA-256-checked tarballs; they are a test tool, not a
crate. Nothing else is reported.

## Pending and caveats

- The host is Docker Desktop on WSL2, not a 2 GB VPS; memory figures are
  per process and do not depend on the host, latency figures would be
  higher on slower disks. Other workloads may have shared the host during
  the run.
- The power-loss runs drop unsynced data through LazyFS, a FUSE file
  system: it reorders and drops data writes, but applies metadata
  operations (create, rename, unlink) immediately, so a missing directory
  fsync is not caught by it. The blob and tantivy paths fsync their
  directories anyway. A hard reset of a virtual machine (NFR-12's other
  method) was not run.
- Kill timings are measured from the writer's start; most kills fall in
  mixed writes, some in opening and catch-up, which is intended.
- No encryption layer, S2's VFS included, gives freshness against rollback:
  an older sealed page, block or chunk put back at its own position still
  authenticates. Same limit as S2.
- The spike's `blobs.rs` binds neither the blob id nor the header into the
  chunk associated data; production story 1.8 does.
- The full-volume kills ran on a tmpfs: tmpfs reports ENOSPC at `write`,
  never at writeback, so a full ext4 volume refusing dirty pages at fsync
  was not exercised. A loop-mounted ext4 volume was deferred; the nightly
  NFR-11 gate of story 1.14 runs on the real binary.
- "Cold" reads are cold for the Linux page cache inside WSL2 (`mincore` at
  0 %), but may still be served by the Windows host's cache of the virtual
  disk, so cold latencies are a lower bound for a real cold disk.
- Expunge never deletes in the spike (it removes memberships and records
  the vanished entries), so FTS5 and tantivy deletes, segment merges after
  deletes and their space reclaim are untested.
- Replay and index catch-up rebuild the index text from the generator
  (`body_text` of the blob number), not by parsing stored blobs; the parse
  cost and its failure cases are not part of these figures.
- The synthetic text is ASCII words from a Zipf vocabulary, which
  understates the token tail of real mail (non-Latin scripts, identifiers,
  base64 debris), so index sizes and rare-term search times are optimistic.
- redb + tantivy commits tantivy before each acknowledgement, which is
  what its append p99 measures; its NFR-11 index check runs after the
  writer's catch-up from the op log, so it checks the caught-up index.
- Torn writes were not injected: LazyFS can tear operations, but the spike
  only used `clear-cache` (drop unsynced writes whole).
