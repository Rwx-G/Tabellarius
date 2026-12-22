---
title: 'Story 1.20: Detect stale database copies and close the durability gaps'
type: 'feature'
created: '2026-12-21'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/docs/stories/spec-1-9-encrypt-every-database-page-in-the-vfs-crate.md'
  - '{project-root}/docs/stories/spec-1-10-open-encrypted-stores-in-an-exclusively-locked-data-directory.md'
  - '{project-root}/docs/stories/spec-1-15-write-blobs-durably-before-the-commit-and-collect-them-safely.md'
  - '{project-root}/docs/stories/spec-1-19-rotate-keys-and-maintain-the-store-without-an-operator.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:**
- **Freshness:** `vfs` authenticates every page but not its freshness. An older sealed page put back in its slot, an older copy of a whole database file, or an older or cut WAL opens without error (`crates/vfs/src/lib.rs`, "What is not protected"). The S2 result in the spine left the defense to the `store` stories, and none took it.
- **Full disk:** the first open of a database with less than a page of free space fails as a refused rollback journal, not as a full disk. The durability loop accepts that error by name.
- **Durability loop:** it misses torn writes and misses ENOSPC on a real ext4 volume, since its full volume is tmpfs.
- **Untested inspection:** the second inspection of the data directory, after the lock is taken, has no deterministic test.

**Approach:**
- **Freshness (owner decision 2026-12-21):** detect partial rollback, meaning one database older than what the others recorded about it, at open and at lazy account open. Refuse that open with a typed error naming the database. A rollback of the whole data directory, every file together, cannot be detected without a trusted external counter; no story plans one (accepted residual). The crate docs and `docs/security/threat-model.md` state that limit.
- **Full disk:** the VFS reports `SQLITE_FULL` in that case, with the root cause established.
- **Durability loop:** add torn writes, injected through a test-only VFS fault layer, and ENOSPC on a loopback ext4.
- **Inspection:** a seam test, reusing the story 1.19 seam mechanism.

## Boundaries & Constraints

**Always:**
- **Freshness records:** every database's progress (its op log head, or a dedicated counter if that is better, with a documented reason) is recorded in at least one other database, at bounded cost and with no cross-database transaction. The consumer watermarks that already exist count as records.
  - At open, a database whose head is below a record another database holds about it is refused as a stale copy (`StoreError` variant naming the database, its head and the recorded position).
  - The reverse case is checked as well: a database whose own records claim positions above its peers' heads, as a rolled-back `global.db` would.
  - The detection granularity (how many commits a rollback must span to be seen) is a constant in `types::limits`, with its reasoning documented. A test shows a rollback inside that window is not detected, and that window is stated as the residual.
- **Restore compatibility:** a database rebuilt by replay, or restored by the future restore story (12.6, new restore epoch), must not trip the check. The records carry what a restore needs to reset them (an epoch or equivalent), and the restore story's contract is stated in the crate docs.
- **WAL cases:** the cases listed in `crates/vfs/src/lib.rs` "What is not protected" are rewritten against the new defense. Each is either detected (with a test) or listed as residual with its reason. The existing tests that document them are updated, never weakened silently.
- **Full disk:** establish why SQLite asks for a rollback journal on the nearly full first open, report it as `SQLITE_FULL` (or the store's full-disk error), and remove the by-name acceptance in `crates/store/tests/durability.rs`.
- **Torn writes:** a test-only fault layer in the VFS (behind the test feature, absent from the production graph, checked by the existing workspace policy) tears a page or frame write at a random offset in the durability loop. After restart, no acknowledged write is lost and no torn page reads as data.
- **ext4 ENOSPC:** the power-loss or kill tier runs part of the loop on a small loopback ext4 volume (privileged container, as LazyFS already is). Writeback ENOSPC is then real.
  - Running in CI needs the tier and the nightly job wired. The workflow change goes through the CI owner: report the needed `scripts/check.sh` and workflow lines instead of editing them if another agent holds those files.
- **Inspection seam:** a test pauses between the two inspections of the data directory and changes it, proving the second inspection catches the change.
- Golden fixtures are never regenerated; a new table or op variant gets its own fixture and lifecycle registration.
- `sh scripts/check.sh` passes; author `Romain G.`; no em dash; no commit; do not edit `CHANGELOG.md` (give the entry in the final report).

**Never:**
- no claim of whole-directory rollback protection;
- no cross-database transaction;
- no fault injection reachable in a release build;
- no weakening of an existing durability assertion.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Old account copy | an `account.db` replaced by an older copy past the granularity | open refused | typed error naming the database |
| Old global copy | `global.db` replaced by an older copy | open refused | typed error |
| Inside window | rollback shorter than the granularity | not detected; test documents the residual | N/A |
| Whole directory | every file replaced by an older set | opens; documented residual | N/A |
| Replay or restore | database rebuilt by replay | opens; records consistent | N/A |
| Nearly full first open | 0 to 3 KiB free | full-disk error | `SQLITE_FULL` mapped |
| Torn write | page or frame torn mid-write, then restart | no acknowledged write lost; torn page never read as data | N/A |
| ext4 ENOSPC | loopback ext4 filled during the loop | writes refused cleanly; restart consistent | full-disk error |
| Inspection seam | directory changed between inspections | second inspection refuses | typed error |

</frozen-after-approval>

## Code Map

- **Spine:** AD-9 (Pages, `server.keys`), the S2 result, AD-5 (op log, replay), AD-11 (consumers, watermarks), AD-8, AD-17.
- **Code:**
  - `crates/vfs/src/{lib.rs,database.rs,wal*.rs}`;
  - `crates/store/src/{open*.rs,database.rs,consumers.rs,replay.rs,accounts.rs,lib.rs}`;
  - `crates/types/src/limits.rs`;
  - `crates/store/tests/{durability.rs,data_directory.rs}`;
  - `docker/powerloss.Dockerfile`, `scripts/check.sh`.
- **Deferred entries this story closes:**
  - vfs freshness (story 1.9);
  - second inspection seam (1.10);
  - full-disk misreport (1.15);
  - torn writes and ext4 ENOSPC (from the 1.5 entry; that entry's FTS5 and parsed-blob parts stay with the search and mail-storage stories, and its directory-fsync part with the release VM gate).

## Tasks & Acceptance

**Execution:**
- [x] Freshness records, checks at open and lazy open, restore contract, granularity constant, tests.
- [x] Rewrite of "What is not protected" against the defense.
- [x] Full-disk root cause and mapping.
- [x] Test-only fault layer and torn writes in the loop.
- [x] Loopback ext4 run.
- [x] Inspection seam test.

**Acceptance Criteria:**
- Given `sh scripts/check.sh`, when it runs, then it exits 0 with every matrix row tested.
- Given `sh scripts/check.sh kills` and `sh scripts/check.sh powerloss` with reduced counts, when they run, then they pass with torn writes and ext4 ENOSPC included.
- Given `sh scripts/check.sh miri`, when it runs, then it passes.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0.
- `TABELLARIUS_KILLS=100 sh scripts/check.sh kills` and `TABELLARIUS_POWER_CUTS=10 sh scripts/check.sh powerloss` -- expected: exit 0.
- `sh scripts/check.sh miri` -- expected: exit 0.

## Implementation Notes

- **Progress** (`crates/store/src/freshness.rs`): a database's progress is its op log head, the `oplog`'s `AUTOINCREMENT` high-water mark in `sqlite_sequence` (`writer::high_water_of`), with its restore epoch. No dedicated counter: the head only grows, survives retention, is moved in the transaction of every op-logged change at no extra cost, and replay rebuilds it exactly (gaps and raises included), so a replayed database matches its records. What it gives up: a commit that logs no op (journal rows, blob collection marks, seal reservations, the wall-clock mark, watermark-only batches, the freshness records themselves) does not move it, so a rollback undoing only such commits is not seen. The consumer watermarks were not used as records: they exist only where a consumer reads across databases, and lag by design.
- **Records**: two bookkeeping tables in every database (`CREATE_FRESHNESS`, created by `set_up`, registered `NO_PERSONAL_DATA` in `lifecycle.rs` `store_tables`): `store_freshness (subject TEXT PRIMARY KEY, epoch, position)`, the subject keyed by `DatabaseName::scope()`, and `store_restore_epoch` (singleton, absent row = epoch 0). `global.db` records `queue.db` and every account database, `queue.db` records `global.db` (`freshness::recorder`). `writer::step`, after a commit and before the reply, calls `record_progress`: when the subject's head is `FRESHNESS_RECORD_POSITIONS` past its latest record (or its epoch changed), the recorder writes the record in a transaction of its own, never in the subject's: no cross-database transaction, and a record is never above a durable head. After a commit the recorder's writer is only tried (`Database::try_write`, `Recording::AfterCommit`): a busy recorder leaves the record to the next commit or to `Store::maintain` (step `FreshnessRecord`), so an account acknowledgement never waits on `global.db`'s writes; nothing is recorded in a recorder whose writer is closed or dead (`WriterQueue::accepts`). Each account database also records the heads of `global.db` and `queue.db`, piggybacked in its own commit transaction (`due_in_commit`, written by `commit` through `write_records`), for the reverse check. Records never move back (upsert guarded by `(epoch, position) >` the stored pair). A recorder write that fails is counted (`Freshness::take_failed_records`, reported as `MaintenanceReport::freshness_records_failed`), and one that stopped the recorder's writes is reported at once through `writer_died` (`Store::stopped_writer`). In memory, `Database::freshness` (`Freshness`) holds the epoch, the head (advanced after each commit and each replay chunk), the latest record its recorder holds about it and, for an account, the records it holds about the server databases.
- **Checks**: `Database::inspect` reads progress and records through the inspection connection (`freshness::read`, tables absent read as empty), into `Inspected::freshness`. Store open: `refuse_stale_servers` checks `global.db` against `queue.db`'s record and the reverse, before either opens. Lazy account open (`accounts::open`, `FreshnessCheck`): the account against `global.db`'s record (read on `global.db`'s read connection with the keyring copies), and `global.db` and `queue.db`'s in-memory progress against the records the account holds. Rule (`Progress::is_behind`): a record of an older epoch is ignored, one of the same epoch above the head or of a later epoch refuses. New errors: `StoreError::StaleCopy { database, head, epoch, recorded, recorded_epoch, recorded_in }`; `EmptyBelowRecord` for a database whose op log is empty below a record (lost, replaced, or a replay stopped before its first transaction); `KeyringBehind` for an account page under a generation `global.db`'s keyring lacks (the likely older `global.db`). `AccountUnknownToGlobal` for an account database on disk that `global.db` holds no key of (a `global.db` older than the account; mapped from `UnknownAccount` when the file exists and is not empty). An account that finds `global.db` or `queue.db` below its record stops that database's writes through `writer_died`. Inspection reads only the records about the server databases (`WHERE subject IN`); freshness rows that do not decode are one `StoreError::Bookkeeping` naming the table and database.
- **Granularity** (`crates/types/src/limits.rs`): `FRESHNESS_RECORD_POSITIONS = 16` op log positions (not commits), reasoning in its doc comment; detection holds only while records are written. A record of a later epoch than the subject's is never due (`Progress::due_over`), so it costs no recorder write per commit. Chosen here, not measured.
- **Replay and restore**: `Store::replay` onto an account opens it with `FreshnessCheck::AcceptEmpty` (a database whose op log is empty opens below its record, so a replay that set up the database and stopped before its first transaction runs again), and before clearing the replay mark reads the restore epoch again (`freshness::read_epoch`, in the same transaction) and refuses a log whose reached head stays below the record (`StaleCopy`, mark left); a complete replay records the head it reached (`Recording::Now`). A replay that fails closes an account database it opened that way (`Store::evict_account`), so nothing serves it without the checks. Restore contract (crate docs, "Stale copies"): the restore story (12.6) picks an epoch above every epoch the directory records, writes it into `store_restore_epoch` of every database it restores before the store serves it (in the replay's first transaction for a database it rebuilds), never lowers it; a restore of `global.db` or `queue.db` alone must go through that epoch. Operator acceptance (`Store::open_accepting`, contract for story 13.6 in its doc): each database named opens without its check (`FreshnessCheck::Accept`, `refuse_stale_servers` skipping it), gets an epoch above its own and its recorder's record (`freshness::accept`), and is recorded at it; the returned `AcceptedCopy` list is for the command's audit record.
- **vfs docs**: "What is not protected" (`crates/vfs/src/lib.rs`) rewritten: the vfs-level cases stay listed, then which the store sees (whole file, WAL tail, WAL header, WAL deleted or cut, once past the granularity) and what is left (inside the granularity, the whole directory together, an older data page spliced under a current `sqlite_sequence` page). `crates/vfs/tests/pages.rs` `a_changed_wal_file_header_reads_as_a_shorter_wal_which_freshness_must_cover` renamed `..._which_the_store_records_cover`, assertion unchanged, pointing at the store test that covers it.
- **Full disk** (`crates/vfs/src/database.rs` `set_journal_mode`): root cause reproduced on the 64 MiB tmpfs. On a database without pages, `PRAGMA journal_mode = WAL` writes page 1 in a transaction that commits when the statement finishes, after the row naming the mode. `pragma_update_and_check` read that row and dropped the statement, so the failed commit's `SQLITE_FULL` was lost; the file stayed empty, SQLite took the database back to rollback-journal mode at its next lock (no pages, no WAL file), and the first write asked for the rollback journal the VFS refuses. The pragma now runs to the end of the statement and reports `SQLITE_FULL`. `crates/vfs/tests/full_disk.rs` checks a full disk, then the open with space back; the 1 to 3 KiB cases were dropped because tmpfs counts free space in whole pages (the reason is in the test); the ext4 runs of the forced kills reach sub-page free space. `first_open_on_a_full_disk` and its imports are gone from `durability.rs`; only `storage_full` remains.
- **Torn writes** (`crates/vfs/src/faults.rs`, feature `fault-injection`, enabled only by `tabellarius-store`'s `test-families`): `faults::tear_write(nth, kept, role, torn)`; the hook is `file.rs` `write_through`, which every database and WAL write goes through: the nth write to a file of `role` writes a prefix of 1 to len - 1 bytes and, when that prefix reached the file, calls `torn(role)` and parks its thread for good (a failed prefix is no tear). In `durability.rs`, one run in three (`TEAR_EVERY`) arms a tear, to the WALs and the database files in turn (`TEAR_WITHIN_WRITES`, `TEAR_WITHIN_DATABASE_WRITES`); the child prints `durability child torn <role>`, the parent kills it and runs the full check. `Tears::check`: at least half the armed children tore, and both roles from `BOTH_ROLES_FROM_ARMED` armed on.
- **VFS fix found by the torn writes** (`crates/vfs/src/file.rs` `DATABASE_HEADER_LEN`): a checkpoint torn while writing page 1 of the database file left a store that never opened again ("the page at byte 0 of the database file does not authenticate"), although the WAL held a whole page 1. SQLite reads the 100-byte database header from the file itself when a connection opens (`sqlite3PagerReadFileheader`), before it looks at the WAL. For that read alone, a page 1 that fails authentication while the keys are proven right (page 2 of the same file opens or, in a file without a page 2, the WAL's first frame does) now reads as an empty file (zeros, `SQLITE_IOERR_SHORT_READ`); SQLite then takes page 1 from the WAL and the next checkpoint writes it back. A full read of page 1 still fails, so a damaged page 1 the WAL does not hold never reads as data. The page 2 condition is load-bearing: without it, a wrong key or scope let SQLite read every WAL frame as a torn tail and delete the WAL on close (caught by `a_wrong_key_scope_or_generation_fails_before_any_row`, and by the wrong-scope step of the new test). A damaged page 1 with no WAL still fails. Tests in `crates/vfs/tests/pages.rs`: `a_checkpoint_torn_at_page_one_reads_page_one_from_the_wal_and_writes_it_back`, `a_damaged_page_one_the_wal_does_not_hold_fails_the_read`. The vfs crate docs name the exception.
- **Store fix found by the ext4 runs** (`crates/store/src/database.rs` `retired_unrecorded`): `vfs` dropped a generation's keys, then the `store_page_keys` update recording the retirement failed for lack of space; every later retirement of that generation asked `vfs` again and failed with `GenerationNotLive`, so the account's maintenance failed until a restart. The database now remembers a generation `vfs` retired and the store did not record, and the next retirement (`retire_generation`, and `record_unrecorded_retirement` before a swept one) records it instead, after `check_before_retiring` passes again. Tests: `crates/store/src/rotation_tests.rs` `a_retirement_whose_record_failed_is_recorded_by_the_next_one` (fails with that exact error without the fix; also checks a refusing check records nothing) and `a_swept_account_retirement_whose_record_failed_is_recorded_by_the_next_one`.
- **ext4** (`durability.rs`): `TABELLARIUS_EXT4_FS` and `TABELLARIUS_REQUIRE_EXT4_FS` (or `CI`); the forced kills' nearly full runs take the capped file systems in turn (`Capped`: tmpfs, then ext4 when mounted), each with its own data directory and side channel. `docker/powerloss.Dockerfile` needs no change: the CI image has `mkfs.ext4`, `mount` and loop support under `--privileged`. The kills tier mounts the ext4 volume (`scripts/check.sh`). After the loop every mounted capped file system must have had runs, and ext4 at least one refusal; a `TABELLARIUS_KILLS` too low to give each capped file system a run is refused by the test, with the minimum derived from `NEAR_FULL_EVERY`.
- **Inspection seam** (`crates/store/src/seams.rs`): story 1.19's pause mechanism is now generic (`Pauses<K>`): the store's points are `Pauses<PausePoint>`, the open pause a process-wide `Pauses<PathBuf>` by data directory path, since no store exists yet. `OpenPause` (tests only) arms it and releases or disarms it on drop, so a failed test leaks no pause (`an_open_pause_dropped_unreached_is_disarmed`). `open_data_directory` calls `pause_between_inspections` right after `lock::acquire`, under `cfg(any(test, feature = "test-families"))`.
- **Build guard**: `tabellarius_vfs::TEST_ONLY_FEATURES_ENABLED` and `tabellarius_store::TEST_ONLY_FEATURES_ENABLED` (which includes the vfs one); the binary refuses to start when it is set (`main.rs` `refuse_test_only_build`), and the release tier runs the release binary once built.
- **Matrix rows** (in `crates/store/src/freshness_tests.rs` unless named): Old account copy, `an_old_account_copy_past_the_granularity_is_refused_and_the_current_one_opens_again`; Old global copy, `an_old_global_or_queue_copy_is_refused_at_store_open` (both server databases), with the reverse case `global_and_queue_put_back_together_are_refused_by_what_an_account_records_of_them` and the WAL cases `a_wal_cut_off_or_ignored_past_the_granularity_is_refused`; Inside window, `a_rollback_inside_the_granularity_is_not_seen_the_documented_residual`; Whole directory, `a_whole_data_directory_put_back_opens_the_documented_residual`; Replay or restore, `an_account_rebuilt_by_replay_opens_and_its_record_stays_consistent`, `a_copy_restored_under_a_new_epoch_opens_and_a_copy_from_before_it_is_refused`; Nearly full first open, `crates/vfs/tests/full_disk.rs` `the_first_open_on_a_full_disk_reports_a_full_disk_and_opens_once_there_is_space`; Torn write and ext4 ENOSPC, `crates/store/tests/durability.rs` forced kills and power cuts; Inspection seam, `crates/store/src/tests.rs` `a_directory_changed_between_the_two_inspections_is_refused_by_the_second` (a foreign file in a fresh directory, a data directory opened to its group). Review additions: `a_copy_exactly_one_granularity_behind_is_refused`, `a_replay_at_a_new_restore_epoch_opens_below_a_record_of_an_older_one`, `a_busy_global_writer_does_not_delay_an_account_commit`, `nothing_is_recorded_in_a_closed_recorder`, `a_refused_record_is_counted_and_a_recorder_it_stopped_is_reported_at_once`, `an_account_database_under_a_generation_global_db_lacks_names_global_db_as_the_likely_cause`, `an_account_database_global_db_does_not_know_names_global_db_as_the_likely_cause`, `a_batch_failing_after_logging_ops_leaves_no_record_above_the_head`, `an_operator_accepts_stale_copies_and_the_store_opens_on_them`; `crates/vfs/tests/pages.rs` `a_young_database_torn_at_its_first_checkpoint_opens_from_its_wal`, `a_damaged_page_one_without_a_wal_fails_the_read`. Pure rules: `freshness::tests`, `faults::tests`.
- **Turn-off checks**: each review fix was removed in turn and its test run without it; every one failed, then the fix was restored. Stale server peer stops its writes (`global_and_queue_put_back_together...`, no stopped writer); `KeyringBehind` (raw `UnknownGeneration` page failure); `AccountUnknownToGlobal` (raw `UnknownAccount`); swept account retirement recorded by the next one (`GenerationNotLive`); recorder only tried after a commit (the acknowledgement waits until the held writer is let go, 60 s); nothing recorded in a closed recorder (a record of 32 written); stopped recorder reported at once (no stopped writer); check rerun before recording a failed retirement (`Ok` instead of `Closed`); open pause disarmed on drop (the pause leaks). Earlier in the story: `retired_unrecorded`, replay eviction, the header-read page-2 and WAL-frame proofs.
- **Other**: two test constants with a misspelled possessive in `journal_tests.rs` and `lifecycle_tests.rs` are renamed `NAMED_AFTER_A_TABLE_OF_ANOTHER_FAMILY` and `REGISTERS_A_TABLE_OF_ANOTHER_FAMILY`. `tests.rs` `keep_wal_on_close` is `pub(crate)` for the freshness tests' crash.
- **Not closed**: whole-directory rollback (owner decision, accepted residual; no external counter planned); a rollback inside the granularity; commits that log no op; an older data page spliced under a current `sqlite_sequence` page (needs a per-page version); an in-place rebuild of `global.db` or `queue.db` waits for the restore story's epoch.

## Review triage (2026-12-22)

Three reviewers ran: Blind Hunter (BH), Edge Case Hunter (ECH) and Verification Gap (VG). Every finding is patched in this cycle.

| # | Finding | Source | Decision |
|---|---------|--------|----------|
| R1 | A replay that fails after its `AcceptEmpty` open leaves the partial account open and serving, with no freshness check. | BH, ECH | patch: evict and close on any replay error; test |
| R2 | A crash or refusal between the `AcceptEmpty` set-up and the replay mark blocks replay for good, with a misleading `StaleCopy`. | BH | patch |
| R3 | The restore epoch is frozen at open, so a restore by replay is always refused, and a higher-epoch record makes every commit pay a recorder write. | BH, ECH | patch |
| R4 | A stale `global.db`/`queue.db` pair is reported per account only, while the server keeps serving and the evidence fades with traffic. | BH, ECH | patch: stop writes and report through the supervisor |
| R5 | A stale `global.db` shows up as a key or page error before the freshness check can name it. | BH | patch |
| R6 | The page-1 exception fails for a young database whose page 2 is only in the WAL. | BH | patch, keeping the proof that the keys are right |
| R7 | Recorder failures are silent; the granularity doc says "always seen" and equates positions with commits. | BH, VG | patch |
| R8 | `record_progress` waits synchronously on the `global.db` writer inside every account's acknowledgement path. | BH | patch |
| R9 | No production path accepts a lost or rolled-back database: `write_restore_epoch` is test-only. | BH | patch: documented operator API with a test; the CLI belongs to story 13.6 |
| R10 | Fault injection and seams can reach a release-profile build of the binary through dev-dependencies. | BH | patch |
| R11 | Every store open reads every account's freshness row. | BH | patch |
| R12 | Freshness row errors are mapped inconsistently. | BH | patch |
| R13 | The tear assertion is too weak, the prefix write's return code is ignored, and the torn file roles are not shown. | BH, VG | patch |
| R14 | The full-disk test skips silently outside CI, and its 1 to 3 KiB cases probably test 0 KiB. | BH, VG | patch |
| R15 | Nothing asserts that the ext4 volume got runs and an ENOSPC. | VG | patch |
| R16 | The swept retirement path of the retired-unrecorded fix is untested. | VG | patch |
| R17 | No test shows that a failed commit cannot push a record above the durable head. | VG | patch |
| R18 | The replay record test cannot tell whether progress is recorded. | VG | patch |
| R19 | The granularity boundary is not tested end to end. | VG | patch |
| R20 | The `vfs` "What is not protected" overstates coverage compared with the store docs. | VG | patch |
| R21 | A record can be written to `global.db` after its clean close, during `Store::close`. | ECH | patch |
| R22 | When the recorder's write stops `global.db` writes, nothing reports it to the supervisor. | ECH | patch |
| R23 | Retrying a retired-but-unrecorded generation skips `check_before_retiring`, including `refuse_if_named`. | ECH | patch |
| R24 | An armed open pause can leak across tests, and it adds a second pause mechanism. | ECH | patch: unify with the 1.19 seams |
| R25 | `docs/security/threat-model.md` is missing. | ECH | orchestrator writes it |

Orchestrator verification after the patches (2026-12-22): `sh scripts/check.sh` exit 0 (684 passed, 0 failed); `TABELLARIUS_KILLS=60 sh scripts/check.sh kills` exit 0 with the ext4 volume mounted (7 ext4 runs, 37 refusals; 20 of 20 armed children tore, 10 database file, 10 WAL); `sh scripts/check.sh miri` exit 0.
