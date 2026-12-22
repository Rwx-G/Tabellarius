---
title: 'Story 1.13: Register the lifecycle of every table, file kind and log stream'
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
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** AD-17 requires every table, file kind and log stream to declare its personal-data category, retention, deletion hook and class, and NFR-23 sets the retention defaults. Stories 1.10 to 1.12 created tables (`oplog`, `store_versions`, `store_page_keys`, `store_op_kinds`, the keyring, derived-table bookkeeping, test families), files (`server.keys`, `.lock`, databases, blob directories) and no log stream yet, and none of them declares a lifecycle. Nothing fails when a new table appears without one, and there is no journal class to write to.

**Approach:** Add a lifecycle registry to `store`, assembled by the binary next to the op registry: each table, file kind and log stream registers its lifecycle; the store registers its own. A PR-tier test opens fresh `global.db`, `queue.db` and `account.db` stores and fails on any table without a registration. `server.keys` is the only key-file entry. Add the journal class's write path (group commit at most every second, outside the `oplog`), and a retention-prune op shape with an absolute cutoff that the test families use.

## Boundaries & Constraints

**Always:**
- **Registration:** a table or log stream declares a personal-data category (a closed enum in `types`, including "none"), a retention (a closed enum: until the user deletes, while the account exists, a fixed duration, until used or expired, until an event such as Shadow mode ending, not applicable), a deletion hook (a closed description: account destruction, the owning op, a retention prune, a builder rebuild, none) and a class (op-logged, derived, journal, bookkeeping, ephemeral, key file). A file kind declares category, retention and deletion hook, with no class. Registrations are data in the owning crate next to its op family (store's own tables in `store`); the registry refuses duplicates and a table registered by a family that does not own it.
- **NFR-23 defaults** are named constants in `types::limits` (Delivery history 30 days, change log and deletion records 30 days, authentication and security events 6 months with IP pseudonymization after 30 days, rejection log 30 days, sender reputation 180 days, Suppression list 180 days, backups 14 daily copies) so the owning stories reference them; this story uses only those its test families need, the rest are declared for later.
- **Store's own registrations:** `oplog`, `store_versions`, `store_page_keys`, `store_op_kinds`, the derived-builder version table, consumer watermarks and intents placeholders only if their tables exist (otherwise they are registered by stories 1.14 and 1.16): bookkeeping. Keyring: op-logged. File kinds: `server.keys` (key file, the only one), `.lock` (no data), account blobs and queue blobs (follow referencing rows), the inbound spool (ephemeral, registered for epic 2), the Shadow sample (until Shadow mode ends). Each database file kind (`global.db`, `queue.db`, `account.db`, their WAL and shared-memory files) is registered.
- **Key file class:** `server.keys` is the only entry of that class; a registry test fails if another entry declares it or if `server.keys` declares another class. Story 1.14's replay test is told (in its deferred item) to show `server.keys` byte-identical after replay.
- **Op log residue:** a registration can carry a residue statement for entities whose ops outlive them; the registry requires it to say the residue is bounded by op log truncation at the next verified backup and by backup retention. A test family uses it.
- **Unregistered-table test (PR tier):** opens fresh stores of each kind with the full binary registry and the test registry, lists every table in `sqlite_master` (FTS5 shadow tables are covered by their parent's registration `[ASSUMPTION from the epic, adopted]`; SQLite's internal `sqlite_` tables are exempt), and fails naming any table without a registration.
- **Journal class:** `store` offers a journal write path for tables of that class: rows are buffered and committed in one transaction at most every second (and on close), never logged in the `oplog`, through a handle that reaches only journal tables; the delay uses the clock's monotonic reading and is tested with `ManualClock`. A test shows an op-logged table that declares a reference (foreign key) to a journal table is refused at registry build.
- **Retention prune:** a test family has a prune op carrying an absolute cutoff the caller computed; replaying it later deletes exactly the same rows (test: apply, then apply the same envelope on a copy at a later `ManualClock` time, same result).
- `sh scripts/check.sh` passes; CHANGELOG `[Unreleased]`; author `Romain G.`; no em dash; no commit.

**Never:** no lifecycle data inferred from table names; no journal row in the `oplog`; no prune that reads the clock inside `apply`; no second key-file entry; no change to existing golden fixtures.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Unregistered table | a fresh store with a table no one registered | PR-tier test fails naming it | N/A |
| FTS5 shadow tables | a registered FTS5 parent | shadow tables covered | N/A |
| Key file | second entry declares key file, or `server.keys` declares another class | registry build fails | typed error |
| Residue | an entity's ops outlive it | registration states the residue bound | registry refuses a residue without it |
| Journal | rows written within a second | one group commit, nothing in `oplog` | N/A |
| Journal reference | op-logged table references a journal table | registry build fails | typed error |
| Prune | prune op with a cutoff, replayed later | same rows deleted | N/A |

</frozen-after-approval>

## Code Map

- Spine: AD-17 (classes table, file kinds, residue), AD-4 (data directory tree), AD-5 (retention prunes as ops), AD-9 (`server.keys`).
- PRD NFR-23 (retention defaults).
- `crates/store/src/{registry.rs,writer.rs,tx.rs,keyring.rs,database.rs,tree.rs,lib.rs}`; `crates/types/src/limits.rs`; `crates/tabellarius/src/registry.rs`.

## Tasks & Acceptance

**Execution:**
- [x] Lifecycle types in `types`, NFR-23 constants in `types::limits`; lifecycle registry in `store` with the store's own registrations and the file kinds; binary assembly.
- [x] Unregistered-table test, key-file test, residue rule; journal write path; prune op in a test family.
- [x] Tests for every matrix row; CHANGELOG; deferred item for story 1.14 (`server.keys` byte-identical after replay).

**Acceptance Criteria:**
- Given `sh scripts/check.sh`, when it runs, then build, fmt, clippy, tests (every matrix row) and `cargo deny` pass.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0.

## Implementation Notes

- **Types** (`crates/types/src/lifecycle.rs`): `PersonalData`, `Retention` (with `LifecycleEvent` for "until an event", `Staged { pseudonymize_after, delete_after }` and `FollowsContents` added after review), `DeletionHook` (a slice per entry: blobs list `BlobCollection` and `AccountDestruction`, the spool `StartupSweep`, database files `FollowsContents`), `LifecycleClass`, `Lifecycle` with `problem()` (personal data needs a retention and a hook that deletes it; `None` stands alone; stages in order), and `OpLogResidue` whose `bounded_by` must hold every `ResidueBound::REQUIRED` entry. NFR-23 defaults are constants in `types::limits` (six months is counted as 183 days); `Retention::SECURITY_EVENTS` uses the pseudonymization and deletion constants. Budget lines untouched. `JOURNAL_PENDING_ROWS_MAX` counts buffered closures, covered by the in-flight budget line.
- **Registrations are data next to the family**: `OpFamily::LIFECYCLE` (default empty, so a forgotten registration is caught by the gap test, never inferred) and `OpFamily::JOURNAL` for journal tables. The store's bookkeeping tables and every file kind live in `crates/store/src/lifecycle.rs`; the keyring registers in `keyring.rs` with a residue statement. `LifecycleRegistry::builder(&Registry)` collects them; the binary adds log streams (none yet) in `crates/tabellarius/src/registry.rs::lifecycle`, and `main` checks it at every start. A family table's class must match how the family owns it (op-logged, derived, journal), and every table a family owns must be registered, so the binary refuses to start otherwise; store tables are bookkeeping only; log streams are journal or ephemeral, and the binary registers none yet (deferred to the logging story). An op-logged table holding personal data must state its residue.
- **Account tables**: account destruction is carried by the `accounts/<account>/account.db` file kind; a table's own hook says what removes its rows while the account lives.
- **Unregistered-table test**: `Store::lifecycle_gaps` lists `pragma_table_list` of every open database (the same tables as `sqlite_master`, plus the `shadow` / `virtual` type that identifies FTS5 shadow tables and their parent). It reports unregistered tables and registered tables a database lacks. `test_families::fresh_store_lifecycle_gaps` opens fresh `global.db`, `queue.db` and one `account.db`; the binary runs it with its families plus the test families (`every_table_of_fresh_stores_of_every_kind_has_a_lifecycle`), the store crate with the test registry, and `tests/lifecycle.rs` with the two external owners. The store's `test-families` feature now also enables `tokio/rt` for that helper's runtime.
- **Key file**: `server.keys` is a file kind with `Some(KeyFile)`; every other entry (table, file kind, log stream) declaring it is `LifecycleError::SecondKeyFile`, `server.keys` under any other class is `ServerKeysClass`, a missing one `ServerKeysMissing`. Other file kinds have no class. The 1.14 deferred item is in `deferred-work.md`.
- **Journal**: `Store::journal(name, JournalRows)` validates the table against the family's `JOURNAL` (Rust type included) and database kind before opening any database, buffers, and commits when the last group commit is `JOURNAL_COMMIT_INTERVAL` old by `Clock::monotonic` (a wall-clock jump does not trigger it); a full buffer whose commit is due commits first. `commit_due_journals` is the tick's entry and returns every failed database; `close_cleanly` flushes (idle account close included) and reports a journal error together with a checkpoint error; a write handed over after the closing commit is refused. Rows write under a new `Scope::Journal` confined to their own table, each in a savepoint so one bad row does not lose the others. Refusals at hand-over are returned and not counted; row and group failures are counted by the store per database with the last description, surviving an account close. `apply` runs under `Scope::Apply { writes, unreadable }` with the journal tables unreadable. FK refusal: `RegistryError::ReferencesJournal`, found by a tokenizer pass over each op-logged schema for `REFERENCES` targets (quoted, schema-qualified and any case).
- **Authorizer fix found on the way**: SQLite reports a read that extracts no column (`count(*)`) with no schema name, so the previous `in_main` check let `apply` count a journal table and refused a builder counting its own table. Reads now treat a missing schema as `main` (`reads_main`, sound because ATTACH and temp tables are refused); tested by `apply_may_not_read_a_journal_table` and the confined journal test.
- **Prune**: test family `Zeta` (`TEST_ZETA`, 0xff06) keeps `zeta_deliveries` (op-logged, `Fixed(DELIVERY_HISTORY_RETENTION)`, residue) and the journal `zeta_attempts`. `Zeta::prune_at(now)` builds `PruneDeliveries { before_unix_ms }`; the test applies it, decodes the logged payload and applies it to a copy of the data directory at a later `ManualClock` time: same rows. Its two id-list lines and two new golden fixtures (`test-zeta/*.v1.hex`) were added; no existing fixture changed.
- **Not covered here**: a family cannot create an FTS5 table yet (schema scope refuses `CREATE VIRTUAL TABLE`), so the FTS5 test creates one behind the API and then opens a test family owning and registering it; the `-shm` file kinds are registered (no personal data) although `vfs` keeps the WAL index in memory; consumer watermarks and intents are left to stories 1.14 and 1.16 (no such table exists); the spool startup sweep, the log streams and a process-level test of the binary refusing an invalid registry are deferred. Deferred items recorded.

## Spec Change Log

## Review Triage Log

Iteration 0 (reviewers: blind-hunter, edge-case-hunter, verification-gap).

| # | Finding | Verdict | Evidence | Route |
|---|---------|---------|----------|-------|
| 1 | Unregistered family tables found only by the PR-tier test, not at start | medium | `build()` holds `owned` | patch |
| 2 | Residue statement optional for personal-data tables | medium | `residue: None` passes | patch |
| 3 | Personal data with no retention or no deletion hook; one hook per entry; no staged retention | medium | `SERVER_DATABASE`, `spool/**`, `BLOB` | patch |
| 4 | Store-owned entries skip class rules; log stream classes unchecked; binary registers no stream | low | `check_table`, `registry::lifecycle` | patch (stream registration deferred to logging) |
| 5 | Journal tables reserved names and collisions untested; `type_id` filter untested; own-table count untested; `server.keys.tmp` transcribed | medium | grep of tests | patch |
| 6 | Journal opens the database before checking the table; full buffer not committed when due | low | `Store::journal` | patch |
| 7 | Journal failures silent and lost on eviction; first error only; close drops an error | medium | `commit_journal`, `close_cleanly` | patch |
| 8 | Journal cap counts closures | low | `JOURNAL_PENDING_ROWS_MAX` | patch (documented) |
| 9 | Untested: account journal, group commit failure, push during close, journal prune, file kinds of later writers | medium | grep of tests | patch |
| 10 | Gap check reopens an evicted account; `FileKind::matches` input undefined | low | `lifecycle.rs` | patch |
| 11 | Duplicate CHANGELOG bullet | low | `CHANGELOG.md` | patch |
| 12 | No process-level test of the start-time registry check | low | binary has no `serve` yet | defer |
