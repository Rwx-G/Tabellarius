---
title: 'Story 1.12: Apply multi-family batches with derived rows atomically'
type: 'feature'
created: '2026-12-20'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/docs/stories/spec-1-11-commit-typed-operations-through-one-writer-per-store.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Story 1.11 gives each store one writer that applies a batch of ops in one transaction, but the batch path has only been exercised by families living inside `store`. Nothing yet shows that two owning crates can each hand ops to one caller's batch through `store`'s public API alone. Nothing shows that a later op's `prepare` sees what an earlier op of the same batch applied. Nothing lets a submission carry derived rows (AD-17), and no op declares whether it grows storage (AD-8 disk reserve).

**Approach:** Exercise the batch path from outside `store`: two test families defined in integration-test code that sees only `store`'s public API, each with op-returning and self-submitting functions. Make `prepare` of op N run after `apply` of op N-1 in the same batch. Add derived tables: each registers its builder name and version, takes rows from the submission in the same transaction, never appears in the `oplog`, and can be rebuilt from op-logged state by its builder (the full replay proof is story 1.14). Make every registered variant declare its storage effect, record it in the committed id list, and expose it.

## Boundaries & Constraints

**Always:**
- **Two owners outside `store`:** two test families, each in its own module under `crates/store/tests/` (an integration test is a crate outside `store`, so it reaches only the public API), each owning its own tables, each exposing functions that return ops for a caller's batch and functions that submit their own batch. They are registered only in the test registry, with golden fixtures and a committed id list like the story 1.11 test families. No new workspace crate, no new dependency.
- **Order inside a batch:** `prepare` and `apply` run op by op in batch order, so op N's `prepare` reads the effects of ops 1 to N-1 of the same batch `[ASSUMPTION from the epic, adopted]`. `seq` values are strictly increasing in batch order and compared by order only.
- **Atomicity:** any failure in a batch (an `apply` error or panic, a refused write, a derived-row error, a failed `prepare`) rolls the whole batch back: no op rows, no derived rows, no `oplog` entries, and the next `seq` and the id allocators are where they were before the batch.
- **Derived tables:** each registers its owning family, its builder name, its builder version and a rebuild function that reads op-logged tables only and writes the derived table only (enforced by the same authorizer approach as `Tx`). A submission carries derived rows for registered derived tables of the families in that batch; the writer writes them in the batch's transaction after the ops apply, through a handle that reaches only those derived tables; they never enter the `oplog`. The builder version is kept in a bookkeeping table written in the same transaction; a mismatch at open is reported for a later background rebuild, not acted on here. A crate-visible `rebuild` of a derived table (drop its rows, run the builder) exists for story 1.14's replay and for the test.
- **Storage effect:** every registered variant declares, with no default, whether it grows storage (`StorageEffect`). The committed id list records the effect next to each variant, so a change shows up in review; the registry test fails if they differ. The store exposes the effect of a variant and of a whole batch (a batch grows storage if any op does) for the disk-reserve check of FR-64, which is not enforced here.
- The keyring family of story 1.11 declares its effects too.
- `sh scripts/check.sh` passes; CHANGELOG `[Unreleased]`; author `Romain G.`; no em dash; no commit.

**Never:** no derived row in the `oplog`; no derived write outside its registered table; no builder reading a derived, journal or other store's table; no enforcement of the disk reserve (epic 12); no change to the envelope encoding or to existing fixtures.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Two owners | one batch built from functions of both test families | one transaction; envelopes in batch order; `seq` increasing | N/A |
| Self-submit | each family's own submit function | commits through the same writer | N/A |
| Prepare sees earlier ops | op 2's `prepare` reads a row op 1 applied | sees it | N/A |
| Third of four fails | `apply` of op 3 errors | no rows, no `oplog` entries, `seq` and ids unchanged | typed error |
| Derived rows | submission with ops and derived rows | derived rows committed, absent from `oplog`; builder rebuild gives identical rows | N/A |
| Derived misuse | derived rows for an unregistered table, or a builder writing elsewhere | refused, batch rolled back | typed error |
| Storage effect | registry built; id list differs in an effect | effect exposed per variant and per batch; test fails naming the variant | N/A |

</frozen-after-approval>

## Code Map

- Spine: AD-5 (Same transaction, Determinism, Derived rows), AD-8 (Disk reserve), AD-17 (classes table).
- `crates/store/src/{writer.rs,tx.rs,registry.rs,ops.rs,envelope.rs,test_families.rs}` and their tests (story 1.11).
- `crates/store/tests/` (integration tests), `crates/store/tests/fixtures/`.

## Tasks & Acceptance

**Execution:**
- [x] Per-op `prepare`/`apply` ordering in the writer; `StorageEffect` on every variant, in the id lists and the registry test; batch effect exposed.
- [x] Derived tables: registration, submission rows, bookkeeping version, authorizer limits, crate-visible rebuild.
- [x] Two external test families in integration tests with fixtures; tests for every matrix row; CHANGELOG.

**Acceptance Criteria:**
- Given `sh scripts/check.sh`, when it runs, then build, fmt, clippy, tests (every matrix row) and `cargo deny` pass.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0.

## Implementation Notes

**2026-12-20.**

- Order inside a batch: the story 1.11 writer already ran `prepare` then `apply` op by op (`writer::commit`), so no writer change was needed; `tests/batches.rs` proves it from outside (`a_prepare_sees_what_earlier_ops_of_its_batch_applied`: an entry's position and a `RemoveLastEntry` target are read in `prepare` from rows earlier ops of the batch applied).
- Storage effect: `StorageEffect { Grows, DoesNotGrow }` and a required `Variant::storage` field (a struct field, so no default exists). The committed id lists gain a fifth field (`code family number Name effect`, text `grows` / `does-not-grow`): the keyring and test-family lists were edited once to add the column, nothing else in them changed, and their header now says the effect may change only together with the declaration. A line without an effect, or with an unknown one, is `MalformedLine`; a different effect is `GoldenProblem::StorageEffectChanged` naming the variant. Keyring ops all grow (each adds rows). `Registry::storage_effect`, `Registry::batch_storage_effect` (an op the registry does not hold is `OpNotRegistered`, as the writer would refuse it) and `Store::storage_effect`. The `Shaped` registry-probe families of `test_support` declare `Grows` through their helper.
- Derived tables: `OpFamily::DERIVED: &[DerivedTable<Self::Error>]` (default empty), each with name, database kind, schema, builder name, builder version (from 1) and `rebuild: fn(&DerivedTx) -> Result<(), E>`. The registry refuses a name that is not a plain lowercase identifier (it enters the rebuild's `DELETE`), a reserved name, a name taken by any op-logged or derived table of the same kind, an empty builder name and version 0 (`RegistryError::DerivedTable`, `ReservedTable`, `TableOwnedTwice`). Tables are created at open under the schema scope of the derived table alone.
- Submission rows: `Batch::derive::<F>(table, write)`, one call per table. `write` runs in the batch's transaction after every op applied, with `&Committed` (the ops as prepared) so rows can name ids allocated in `prepare`. Rows for a table `F` does not register in this kind of database (or `F` registered for another type) are `StoreError::DerivedTableNotRegistered`, and rows of a family with no op in the batch `DerivedFamilyNotInBatch`; both are refused before the transaction and are not counted. An error, panic or refusal in `write` is `StoreError::DerivedFailed { source: OpFailure::Derived | Panicked | Refused, step: Step::DeriveRows }`, rolls the batch back and is counted in `op_failures`.
- Authorizer: `Scope::Derived { writes, reads }` reuses the `apply` rule for writes (one table) and limits `SQLITE_READ` to `reads` (`Denial::ForeignRead`). Interpretation: rows a batch carries "reach only those derived tables", so they read and write their own derived table only (a `DELETE ... WHERE` of its own rows reads it; `epsilon` uses that); a builder reads the database's op-logged tables (any family's) only, never a derived, bookkeeping or SQLite table, its own included, and writes its own table only. The store empties the table before the builder runs.
- Builder record (interpretation of "written in the same transaction"): `store_derived_builders (derived_table, builder, builder_version)` in each database's bookkeeping, written in the transaction that builds the table: the open transaction creating a fresh database's tables (empty op-logged tables give empty derived tables) and a rebuild. Rows a batch carries do not touch it, since marking a stale table current on a write would hide the rows the old builder left. At open, a recorded builder differing from the registered one, or a derived table created in a database that already held data (no record), is listed by `Store::stale_derived`, nothing more.
- Rebuild: `Store::rebuild_derived` (`pub(crate)`, `expect(dead_code)` outside tests, since only story 1.14's replay will call it) runs `writer::rebuild` on the pool under the write connection's lock: `DELETE FROM` the table, the builder under the derived scope, the record, one transaction; success clears the stale entry. Being crate-visible, it is tested in `src/derived_tests.rs` with `test_support::Deriving<SHAPE>` families (rows identical after a rebuild, a builder writing an op-logged table, reading the `oplog`, reading another derived table, version change and a table added to a database with data). The integration tests check the external family's derived rows against the words its builder would give, computed from the entries.
- External families: `FamilyId::TEST_DELTA` (`0xff04`) and `TEST_EPSILON` (`0xff05`) under `test-families`; `crates/store/tests/owners/{delta,epsilon}.rs`, assembled by `owners::registry()` and used by `tests/batches.rs` (every matrix row but the rebuild). Committed id list and fixtures under `crates/store/tests/fixtures/owner-ops/`, written once from the hex the failing check printed and checked by hand against the envelope layout of the committed `test-beta/AddNote.v1.hex` and the postcard encoding of each payload. No existing fixture changed.
- Left for later stories: the builder of `epsilon_entry_words` is never run (rebuild is crate-visible); background rebuild of stale tables; derived tables in replay (1.14) and in the lifecycle registry (1.13); disk-reserve enforcement (epic 12).

**2026-12-20, after review.** These supersede the matching points above.

- Rows required, once: each `Variant` declares the derived tables of its family it changes (`Variant::derived`, required like `storage`; the registry refuses a name its family does not register in the variant's kind of database, `RegistryError::VariantDerivedTable`). The writer refuses, before anything runs, a batch holding such an op without rows for each table (`StoreError::DerivedRowsMissing`) and a batch carrying rows for one table twice (`DerivedRowsTwice`); the check runs again after each `prepare`, since a `prepare` may change an op's variant (that case rolls back). `epsilon`'s two variants change `epsilon_entry_words`.
- Open drops: a derived table, and its record, that the registry no longer registers for the database's kind is dropped at open, so registering it again reports it stale (no record) instead of current. A stale table (builder name or version differing, or no record on an existing database) is dropped at open and created again from the registered schema, empty, since the schema may change with the builder; the rebuild fills it. The record keeps the old builder until the rebuild.
- Builders read the op-logged tables and their own table (so `UPDATE`, `DELETE ... WHERE` and upserts work), still never another derived table. Statements the store builds around registered names (the rebuild's `DELETE`, the open's `DROP`, the keyed-hash check of DEK retirement) quote them.
- `Registry::storage_effect::<F>` goes through the registered-type lookup; `Registry::batch_storage_effect` and `Store::storage_effect` take the target database and refuse an empty batch and an op of another kind of database, as the writer would. `StorageEffect` counts what an op does beyond its `oplog` entry, which every op appends; `delta::RenameFolder` grows (a new name may be longer), and its committed id line says so.
- New in-crate tests: rows missing or carried twice, a `prepare` promoting an op to a variant changing a derived table, unregister then re-register, a schema change, a builder renamed at the same version, a failed rebuild leaving the table stale, a builder using `DELETE ... WHERE`, a table named `order`, a derived table of an account database, rebuilds interleaved with submissions, a rebuild after writes stopped.

## Spec Change Log

## Review Triage Log

Iteration 0 (reviewers: blind-hunter, edge-case-hunter, verification-gap).

| # | Finding | Verdict | Evidence | Route |
|---|---------|---------|----------|-------|
| 1 | A batch can omit the derived rows its ops affect; a table can be derived twice | high | `commit` accepts `RemoveLastEntry` alone | patch (variants declare affected derived tables) |
| 2 | Unregistered then re-registered derived table looks current | high | record kept | patch (drop table and record at open) |
| 3 | Builder change keeps the old derived schema | medium | `create_table` if not exists | patch |
| 4 | Builder cannot read its own table | medium | `derived_rule` | patch |
| 5 | Keyword table names break generated SQL | low | `is_identifier` | patch |
| 6 | `batch_storage_effect` and `storage_effect` differ from the writer's checks | low | `registry.rs` | patch |
| 7 | "Does not grow" undefined; `RenameFolder` misdeclared | medium | `ops.rs`, id list | patch |
| 8 | Doc slips; error field; derives | low | review reading | patch |
| 9 | Untested: builder rename, account database, concurrent rebuild, stopped writes, failed rebuild | medium | grep of tests | patch |
| 10 | Error enums not `#[non_exhaustive]` | low | workspace-internal API | reject |
| 11 | External builder never run from integration tests | low | rebuild crate-visible by spec | reject |
