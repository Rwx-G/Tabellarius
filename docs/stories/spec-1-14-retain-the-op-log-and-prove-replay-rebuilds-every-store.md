---
title: 'Story 1.14: Retain the op log and prove replay rebuilds every store'
type: 'feature'
created: '2026-12-20'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/docs/stories/spec-1-11-commit-typed-operations-through-one-writer-per-store.md'
  - '{project-root}/docs/stories/spec-1-12-apply-multi-family-batches-with-derived-rows-atomically.md'
  - '{project-root}/docs/stories/spec-1-13-register-the-lifecycle-of-every-table-file-kind-and-log-stream.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** AD-5 promises that every store can be rebuilt from its op log (NFR-15) and that the log is kept exactly as long as backups and durable consumers need it; AD-11 makes durable consumers read the log behind watermarks advanced with their effects. Stories 1.11 to 1.13 write the log, but nothing reads it back: no replay, no consumer watermark, no retention, no proof that two stores fed the same ops end equal, and nothing exercises a `seq` with gaps.

**Approach:** Add to `store` durable consumers with per-target-store watermarks, log retention bounded by the latest verified snapshot position and the lowest watermark, alerts through an injected `AlertSink` trait in `types`, replay of a recorded log onto an empty store (which sets every watermark to the position reached and rebuilds derived rows), a `store` op that raises a store's `seq` to a given value (the AD-6 import raise), a logical dump of op-logged tables, and the PR-tier property test with a committed corpus of encoded ops.

## Boundaries & Constraints

**Always:**
- **Durable consumers (AD-11):** a consumer is registered with an id and reads a source store's `oplog` from its watermark. For each target store it writes to, its watermark for that `(source store, target store)` pair lives in the target store's bookkeeping table and advances in the same transaction as its effects there; effects are idempotent on the source `(store, seq)`. Test with a consumer writing to two target stores and a failure forced between them: after restart only the missing half runs, nothing twice.
- **Positions:** consumers, retention, replay and dumps compare log positions by order only; a watermark inside a gap resumes at the next existing entry. No code computes `seq + 1` as "the next entry".
- **Seq raise:** a store-owned op raises a database's `seq` so that the next entry's `seq` is above a given value (no effect if already above), logged like any op; replay reproduces the gap exactly. Golden fixture and id list entries as for every variant.
- **Snapshot position:** a bookkeeping record of the latest verified backup snapshot position per store, set by a crate-visible function (the backup story calls it later); with none recorded, retention truncates nothing.
- **Retention:** a retention pass truncates the `oplog` strictly below the older of the recorded snapshot position and the lowest durable watermark of every consumer of that store; it is a bookkeeping deletion, not an op. Two alerts go through the `AlertSink` trait (defined in `types`, injected by the caller, a no-op implementation and a recording test implementation provided): log growth past a threshold of entries without a verified snapshot, and a consumer lagging past a threshold of entries. Thresholds are constants in `types::limits` `[ASSUMPTION from the epic: initial values chosen here, recorded in the constants' docs]`.
- **Replay:** given a store's recorded `oplog` (as envelope bytes), replay onto an empty store of the same kind applies every op through the registry's `apply` in order with the recorded `seq`, `at`, actor and origin, writes the same `oplog`, sets every consumer watermark held in that store to the position reached, and rebuilds every derived table with its builder. Unknown ops refuse replay with the 1.11 typed error. Replay never reads the clock inside `apply`.
- **Logical dump:** a deterministic dump of every op-logged table of a store (lifecycle registry of story 1.13 decides the class), sorted by primary key, excluding derived, journal, bookkeeping and ephemeral tables; `server.keys` is not part of any dump and a test shows replay leaves it byte-identical.
- **Property test (PR tier):** random op sequences from every registered family (production and test registries) on two empty stores of each kind (`global.db`, `queue.db`, `account.db`) give identical dumps; a bounded case count keeps it inside the PR tier, with the seed printed on failure. No new dependency: the generator uses a small seeded PRNG written in the test code.
- **Corpus:** a committed corpus per store kind under `crates/store/tests/fixtures/replay/`, stored as encoded envelope bytes with the expected dump; replaying it onto an empty store gives the expected dump, so a codec change fails here as well as on the golden fixtures. Later families extend the corpus; how to extend it is documented next to it.
- **Gap test (PR tier):** raise `seq` by an arbitrary amount between two ops; a consumer, a retention pass and a replay run across the gap with no missed or repeated effect.
- `sh scripts/check.sh` passes; CHANGELOG `[Unreleased]`; author `Romain G.`; no em dash; no commit.

**Never:** no truncation without a recorded verified snapshot; no watermark advanced outside the transaction of its effects; no consumer effect keyed on anything but the source `(store, seq)`; no `seq + 1` arithmetic for positions; no regenerated golden fixture; no new dependency.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Two targets, crash between | consumer effect committed in target A, failure before B | after restart only B runs | N/A |
| No snapshot | retention with watermarks but no snapshot | nothing truncated; growth alert past threshold | N/A |
| Snapshot and watermarks | both recorded | truncated below the older | N/A |
| Lagging consumer | watermark far behind | alert through `AlertSink` | N/A |
| Replay | recorded log onto an empty store | equal dump, watermarks at the end, derived rows rebuilt, `server.keys` unchanged | unknown op refused |
| Property | random sequences on two stores of each kind | equal dumps | seed printed |
| Corpus | committed bytes replayed | expected dump | N/A |
| Gap | `seq` raised between two ops | consumer, retention and replay skip nothing and repeat nothing | N/A |

</frozen-after-approval>

## Code Map

- Spine: AD-5 (Retention, Replay, Proof), AD-6 (import raise), AD-11 (durable consumers), AD-2 (`AlertSink` injection), conventions (Test tiers).
- `crates/store/src/{writer.rs,envelope.rs,registry.rs,database.rs,keyring.rs,lib.rs}` and the lifecycle registry of story 1.13; `crates/types/src/{limits.rs,lib.rs}`.

## Tasks & Acceptance

**Execution:**
- [x] `AlertSink` in `types`, thresholds in `types::limits`; seq-raise op with fixture; snapshot position record.
- [x] Durable consumers and watermarks; retention pass with alerts; replay; logical dump.
- [x] Property test, committed corpus, gap test; tests for every matrix row; CHANGELOG; deferred items.

**Acceptance Criteria:**
- Given `sh scripts/check.sh`, when it runs, then build, fmt, clippy, tests (every matrix row) and `cargo deny` pass, and the PR tier stays under five minutes added.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0.

## Implementation Notes

- **Alerts and limits** (`crates/types/src/alert.rs`): `AlertSink` (`raise(Alert)`, infallible for the caller), `Alert::{OpLogGrowthWithoutSnapshot, ConsumerLagging}`, `NoAlerts`, `RecordingAlerts`. `types::limits` gains `OPLOG_ENTRIES_WITHOUT_SNAPSHOT_ALERT` (1,000,000), `CONSUMER_LAG_ALERT_ENTRIES` (100,000) and `REPLAY_ENTRIES_PER_TRANSACTION` (1024) and `RETENTION_ENTRIES_PER_TRANSACTION` (1024), each documented as an initial value chosen here; the memory budget lines are untouched.
- **Seq raise** (`crates/store/src/sequence.rs`): `SequenceFamily`, `FamilyId::SEQUENCE` (code 2), one variant per kind of database (a variant applies to one kind), payload `RaiseSequence { above }`, no table, `DoesNotGrow`. `apply` only refuses a value past `SEQ_RAISE_MAX` (2^62, far below SQLite's signed key limit, so a database raised to it still has room; a test raises to exactly the cap and logs the next entry above it); the store does the raise: the writer keeps a running high-water mark across a batch (ops after a raise in the same batch land above it) and `writer::raise_high_water` sets `sqlite_sequence` after the append, never lowering it. Replay applies the same rule, so the gap and the final high-water mark are reproduced. Registered in the binary (`crates/tabellarius/src/registry.rs`), id list lines and golden fixtures `crates/store/tests/fixtures/ops/sequence/*.v1.hex` written from the hex the failing test printed; no existing fixture changed.
- **Bookkeeping**: `store_consumer_watermarks (consumer, source, position)`, `store_snapshot_position` (singleton), `store_oplog_truncated` (singleton, the truncation floor) and `store_replay_in_progress` (singleton mark) in every database, created with `CREATE TABLE IF NOT EXISTS` at every open, registered in `store_tables()` as bookkeeping without personal data. A watermark names its source by `DatabaseName::scope` (`global`, `queue`, `account/<id>`).
- **Consumers** (`crates/store/src/consumers.rs`): registered with the op registry (`RegistryBuilder::consumer`, `RegistryError::Consumer` for a malformed id, no target, a kind named twice, a duplicate id, or a server source with account targets). `Batch::advance_watermark` is written by the writer inside the batch's transaction after the ops and derived rows; a position at or below the target's watermark refuses the whole batch (`AlreadyConsumed`), which makes effects idempotent on the source `(store, seq)`. A watermark-only batch is allowed (`EmptyBatch` now means neither op nor advance). `Store::consumer_entries` reads `seq > watermark ORDER BY seq`; nothing adds one to a position. `Store::submit` first checks each advance against its source (`Store::bound_advances`): an advance past the source's high-water mark is `AdvancePastLog`, and the source's truncation floor is carried to the writer, which refuses a watermark below it, or none while it is set (`HistoryTruncated`); `consumer_entries` applies the same check and refuses a limit of zero (`ZeroEntriesAsked`). Reading the source before queueing is sound because its high-water mark and floor only grow and retention never moves the floor above a held watermark. `Registry::batch_storage_effect` runs `check_advances` too. A consumer whose source kind is among its targets must skip the entries it produced (by origin or actor); documented on `Consumer` and tested with `GLOBAL_FEEDER` writing into `global.db`.
- **Retention** (`crates/store/src/retention.rs`): watermarks of every consumer of the source kind are read from each target first (they only move forward, so an older read keeps more), then the source's snapshot is read, entries `seq < floor` are deleted oldest first in transactions of `RETENTION_ENTRIES_PER_TRANSACTION` (each its own `Database::write`, each recording the floor in `store_oplog_truncated` when it deleted something), and a last transaction counts the entries above the snapshot and above each watermark for the alerts, which are raised after the pool job. The chunk size is injectable in the crate (`retain_oplog_with`). `record_verified_snapshot` is crate-visible and keeps the larger position; `snapshot_position` is public. Thresholds are injectable inside the crate (`AlertThresholds`) so the tests need no million-entry log.
- **Replay** (`crates/store/src/replay.rs`): a first pass decodes and checks every envelope one at a time, keeping none (decodes, position in range, actor within the cap, known for this kind else `UnknownOp`, an op of another kind is `ReplayMalformed`, past the entry before it and past the value a raise before it moved the `seq` above, else `ReplayOutOfOrder`); a second pass decodes and applies one chunk at a time, so the log is never held decoded whole. Chunks of `REPLAY_ENTRIES_PER_TRANSACTION` (injectable in the crate, `replay_with`) run through `Database::write` (so the seal reservation covers each), each first checking the high-water mark is where the previous chunk left it. The first chunk also requires empty watermark, snapshot and truncation bookkeeping (else `ReplayTargetNotEmpty`) and writes the `store_replay_in_progress` mark, which `Store::replay` clears after the derived rebuilds; a database carrying it is refused at open (`ReplayUnfinished`, checked in `read_without_writing` before anything is written). Each op goes through a new type-erased `FamilyEntry::replay` (decode then `apply`, no `prepare`, no clock) under the same `Scope::Apply` as the writer, then its row is inserted with the recorded fields and the payload bytes as recorded. The last transaction sets the watermarks of consumers reading this database into itself to the position reached; then every derived table of the kind is rebuilt through `Store::rebuild_derived` (its `expect(dead_code)` is gone).
- **Interpretation to review**: "sets every consumer watermark held in that store to the position reached" is implemented for the watermarks a database holds for its own `oplog`. A watermark it holds for another database's `oplog` has no position in its own log and is left unset (the replay test asserts both); a deferred item gives it to the backup and restore story, whose snapshots carry the bookkeeping.
- **Logical dump** (`crates/store/src/dump.rs`): `Store::logical_dump(name, &LifecycleRegistry)` takes the tables the lifecycle registry classes as op-logged for the kind, by name, each with its columns from `pragma_table_info` and rows ordered by primary key (`rowid` for a table without one); values print unambiguously (text debug-escaped, blobs as hex, reals in full). The dump ends with every `sqlite_sequence` row sorted by name, so the property test, the corpus and `assert_equal` compare the allocator marks too: replay runs no `prepare`, and the crate docs state the rule that an id a `prepare` allocates is inserted by that op's `apply`. `server.keys` is not a table; the replay test reads it before and after replay and after close and finds it byte-identical.
- **Tests** (unit, since the test families live in the crate): `consumer_tests.rs` (registry refusals, same-transaction advance, `AlreadyConsumed`, the two-targets failure then restart running only the missing half, watermark inside a gap), `retention_tests.rs` (no snapshot with the growth alert, floor below the older of snapshot and watermarks, missing watermark, lagging consumer, account source with server targets, snapshot only), `replay_tests.rs` (raise semantics, equal dumps and oplogs and high-water marks for every kind with watermarks and `server.keys`, refusals, derived rebuild, property, corpus, gap). After review: advance past the log and a zero limit, a consumer writing into its own source, an account-to-account consumer over two accounts (cross-account advance refused, retention reads the account's own watermark, replay sets it), retention in chunks of two, the growth alert counted above a snapshot, a consumer registered after a truncation, replay in chunks of two, a replay failing part way then reopened (`ReplayUnfinished`) and failing in its first transaction (nothing written, no mark), `ReplayMalformed` for position 0, a position past `i64` and an oversized actor, `ReplayOutOfOrder` under a raise, and a target holding a watermark or a snapshot position. Shared helpers in `oplog_test_support.rs`.
- **Property test**: `random_op_sequences_replayed_onto_empty_stores_give_identical_dumps`, 16 cases of 40 batches per kind over Keyring (including `add_shadow_dek` and `rotate_account_dek`), Sequence, Alpha (failing batches included), Beta, Gamma and Zeta, each replayed onto a second empty store and compared by dump, recorded `oplog` and high-water mark. SplitMix64 in the test; the seed comes from `TABELLARIUS_REPLAY_SEED` (a value that does not parse panics) or `RandomState`, and a drop guard prints it on failure (checked by forcing a failure once). Owner families of the integration tests (Delta, Epsilon) are not in it; derived tables are covered by the `Deriving` test family in its own test.
- **Corpus**: `crates/store/tests/fixtures/replay/<kind>.oplog.hex` and `<kind>.dump`, written by the ignored generator `extend_the_replay_corpus`, which appends only op kinds (family, variant, version) absent from the committed files and keeps committed envelopes byte for byte; `README.md` beside them says how to extend it. The corpus test also fails when an op kind a log of that kind can hold has no op in that kind's file (the Alpha variants whose `apply` always fails are the only exemption). Keying on op kinds added `AddAccountDek`, `AddShadowDek` and `RewrapKeys` (the last under a second KEK generation) to the global file, after the committed envelopes, which are unchanged; the three `.dump` files were rewritten by the generator because the dump format gained `sqlite_sequence` (the corpus is new in this story and was never committed). `.gitattributes` keeps the directory LF.
- **Timings** (CI image, debug build, this host, each test run alone): property test 6.5 s, corpus test 0.11 s, gap test 0.15 s, every other new test between 0.08 s and 0.20 s; the store's unit tests run in 7.4 s in all.

## Spec Change Log

## Review Triage Log

- 2026-12-20, coordinator review: accepted the two interpretations (replay sets only own-log watermarks; server-to-account consumers refused until `notify`). Fixed in the same cycle: advance past the source log, truncation floor recorded and enforced, zero limit, `SEQ_RAISE_MAX` at 2^62, ordering under a raise, empty bookkeeping and the replay-in-progress mark, allocator marks in the dump, two-pass replay, chunked retention, `batch_storage_effect` checking advances, self-targeting consumers documented and tested, corpus keyed on op kinds, unparsable seed panics, CHANGELOG API list, and the missing tests. Deferred by the coordinator: watermark rows naming a destroyed account, alert deduplication and clearing; deferred here: a start for a consumer registered after a truncation.

Iteration 0 (reviewers: blind-hunter, edge-case-hunter, verification-gap).

| # | Finding | Verdict | Evidence | Route |
|---|---------|---------|----------|-------|
| 1 | Advance past the source high-water mark accepted; consumers start silently after a truncation; limit 0 looks caught up | high | `consumers.rs` | patch |
| 2 | A raise up to `i64::MAX - 1` bricks the database | high | `SEQ_RAISE_MAX` | patch (cap 2^62) |
| 3 | Replay accepts entries below a raised floor, a target with bookkeeping, and leaves no marker after a partial failure | high | `replay.rs` | patch |
| 4 | Allocator marks not reproduced by replay and not compared | high | `prepare` skipped in replay | patch (compare every `sqlite_sequence` row, rule documented) |
| 5 | Whole log held twice in memory during replay | medium | `recorded_oplog` | patch (paged passes) |
| 6 | Retention deletes in one unbounded transaction | medium | `retain_oplog_with` | patch |
| 7 | `batch_storage_effect` skips advance checks | low | `registry.rs` | patch |
| 8 | Self-targeting consumers undocumented | low | `check_consumer` | patch |
| 9 | Corpus coverage keyed on family only; bad seed falls back to random; CHANGELOG API | low | `replay_tests.rs` | patch |
| 10 | Untested: chunk boundaries, growth with snapshot, account-to-account consumer, `ReplayFailed`, malformed envelopes | medium | grep of tests | patch |
| 11 | Corpus files absent from the review diff | false | excluded from the diff by the orchestrator; present in the tree | reject |
| 12 | Watermark rows of destroyed accounts; alert deduplication | low | no destruction path or `alert` crate yet | defer |
| 13 | Replay leaves cross-database watermarks unset | low | restore story restores all databases | accepted interpretation |
