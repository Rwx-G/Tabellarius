---
title: 'Story 1.16: Complete cross-store flows through registered intents'
type: 'feature'
created: '2026-12-20'
status: 'done'
baseline_commit: 'NO_HEAD'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-1-context.md'
  - '{project-root}/docs/stories/spec-1-14-retain-the-op-log-and-prove-replay-rebuilds-every-store.md'
  - '{project-root}/docs/stories/spec-1-15-write-blobs-durably-before-the-commit-and-collect-them-safely.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** AD-27 forbids cross-database transactions: a flow that spans stores starts with a commit in `global.db` or `queue.db` recording an intent, and each follow-up in another store is idempotent on the intent id, so a crash between two commits never leaves half a flow. `store` has writers, op logs and durable consumers, but no intent table, no `IntentHandler`, no intent registry and no startup sweep.

**Approach:** Add to `store` the `IntentHandler` trait, intent kinds registered like op families (ids in `types`), a bookkeeping `intents` table in `global.db` and `queue.db` written in the same transaction as the ops that start a flow, a bookkeeping record of applied intent ids in every target store, and a startup sweep that completes every open intent in `global.db` and `queue.db` before the store reports ready, opening only the account databases an open intent names. Test kinds exercise it, and the forced-kill loop of story 1.15 gains intent flows.

## Boundaries & Constraints

**Always:**
- **Registry:** intent kind ids registered in `types` (one range per owning crate, test kinds only under the test feature); each kind has exactly one handler; the binary assembles the intent registry next to the op and lifecycle registries; a PR-tier test fails on a kind without a handler and on a duplicate kind id, and the binary refuses to start on either.
- **Start:** a flow starts by submitting, to `global.db` or `queue.db`, a batch whose transaction also inserts the intent row (kind, deterministic id derived from the flow's own inputs by the caller, encoded payload with `postcard`, created-at from the caller). Starting an intent with an id already present is a no-op returning the existing intent. Each kind documents the authoritative store of the entity it touches.
- **Follow-ups:** a handler's follow-up step submits a batch to its target store whose transaction also records the intent id as applied there (bookkeeping, registered in the lifecycle registry); running it twice has the effect of once `[ASSUMPTION from the epic, adopted]`. When every follow-up is applied, the intent is marked complete in its origin store; completed intents are pruned after a retention constant in `types::limits`.
- **Startup sweep:** at open, before `Store::open` returns, every open intent in `global.db` and `queue.db` is completed by its handler, in creation order per store. Account databases are never enumerated; only those named by an open intent are opened. A handler failure leaves the intent open, is reported with a typed error naming the kind and id, and does not stop other intents; whether the store then reports ready is a documented decision with a test.
- **Forced kills:** the nightly forced-kill loop of story 1.15 adds intent flows (start in `global.db` or `queue.db`, follow-ups in one or several `account.db`); after each restart every follow-up is applied exactly once.
- **Lifecycle:** the `intents` and applied-intent tables are registered as bookkeeping (story 1.13).
- `sh scripts/check.sh` passes; CHANGELOG `[Unreleased]`; author `Romain G.`; no em dash; no commit.

**Never:** no cross-database transaction; no flow starting in an `account.db`; no account database enumeration at startup; no follow-up that is not idempotent on the intent id.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Registry | kind without handler; duplicate kind id | PR-tier test fails; binary refuses to start | typed error |
| Start | flow batch in `global.db` | ops and intent row in one transaction | duplicate id is a no-op |
| Follow-up twice | same intent applied twice in a target store | effect once | N/A |
| Crash after start | killed after the intent commit | sweep completes it before ready | N/A |
| Sweep scope | open intents naming two accounts among many | only those two account databases opened | N/A |
| Handler failure | handler errors during the sweep | intent stays open; error names kind and id; other intents complete | typed error |
| Forced kills | intent flows in the nightly loop | every follow-up applied exactly once | N/A |

</frozen-after-approval>

## Code Map

- Spine: AD-27, AD-17 (bookkeeping), AD-4 (tree), AD-11 (consumers, for the distinction).
- `crates/store/src/{writer.rs,registry.rs,lifecycle.rs,accounts.rs,lib.rs}`, the consumers and replay of story 1.14, the forced-kill loop of story 1.15; `crates/types/src/{family.rs,limits.rs}`; `crates/tabellarius/src/{registry.rs,main.rs}`.

## Tasks & Acceptance

**Execution:**
- [x] Intent kind ids, `IntentHandler`, intent registry and binary assembly; `intents` and applied-intent tables with lifecycle entries.
- [x] Start, follow-up, completion and prune; startup sweep.
- [x] Test kinds; tests for every matrix row; forced-kill loop extended; CHANGELOG; deferred items.

**Acceptance Criteria:**
- Given `sh scripts/check.sh`, when it runs, then build, fmt, clippy, tests (every matrix row) and `cargo deny` pass.
- Given the forced-kill test run locally with a reduced count, when it runs, then it passes with intent flows included.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0.

## Implementation Notes

- **Kinds** (`crates/types/src/intent.rs`): `IntentKind` mirrors `FamilyId` (code and name, only constants). `IntentKind::RANGES` gives `store`, `delivery`, `queue` and `migrate` (the AD-27 Binds) one range each; `TEST_RANGE` holds the test kinds, which exist only under the `test-families` feature. `REGISTERED` is empty: no production flow exists yet. Unit tests: unique codes and names, disjoint ranges without code 0, production kinds in an owning crate's range, test kinds in the test range.
- **Limits** (`crates/types/src/limits.rs`, constants only): `INTENT_ID_MAX_BYTES` (256), `INTENT_RUN_WINDOW` (30 days), `INTENT_APPLIED_RETENTION` (60 days), `INTENT_RETENTION` (equal to the applied retention), `INTENT_ROWS_PER_TRANSACTION` (256), `INTENT_SWEEP_FAILURES_REPORTED` (64). `const` assertions keep the applied retention above the run window and the completed-intent retention at least the applied one. Initial values chosen by this story, not measured. `LifecycleEvent::IntentSettled` (`crates/types/src/lifecycle.rs`) names the end of an intent's retention.
- **Handler and registry** (`crates/store/src/intents.rs`): `IntentHandler` has `KIND`, `HOME` (`IntentHome::Global` or `Queue`, so a flow starting in an `account.db` cannot be written), `AUTHORITATIVE` (readable through `IntentRegistry::authoritative`), a `postcard` `Payload`, `targets` and `follow_up` (ops pushed onto a batch the store builds with the starting batch's actor, origin and time, so a rerun gives the same ops). Handlers run synchronously on the runtime, during the open among other places, with no timeout: the trait docs require them to be fast and non-blocking. The registry keeps each handler's `TypeId` and home; `build()` refuses a duplicate kind; `require(kinds)` and `require_registered()` refuse a kind without a handler. The binary assembles `registry::intents()` beside the op and lifecycle registries; `main` refuses to start on its error; `every_registered_intent_kind_has_exactly_one_handler` is the PR-tier test.
- **Ids**: `IntentId::new` takes at most `INTENT_ID_MAX_BYTES` of printable ASCII (space included).
- **Tables**: `store_intents` in `global.db` and `queue.db` (`ordinal INTEGER PRIMARY KEY AUTOINCREMENT`, kind, id, payload, `postcard` actor and origin, `at` the batch's time, `created_at` the store's clock at the start's commit, `completed_at`, unique kind and id) and `store_applied_intents` in every database (home, kind, id, the home's ordinal, recorded time; key on all four), created at open with the other bookkeeping, registered as bookkeeping in `lifecycle.rs` (`INTENTS`: mixed personal data, `Retention::UntilEvent(LifecycleEvent::IntentSettled)` since an open intent is kept until it completes or an operator settles it, retention prune; `APPLIED_INTENTS`: metadata, `Fixed(INTENT_APPLIED_RETENTION)`, retention prune). The ordinal never repeats, so a flow started again under the same id after its intent was pruned is a new instance and never meets the old flow's applied records. The `store_intents` allocator mark is left out of logical dumps, with the bookkeeping it numbers.
- **Start**: `Store::start_intent::<H>(id, payload, batch)` refuses a kind without a handler (`NoIntentHandler`) and a registered kind whose handler type is not `H` (`IntentHandlerMismatch`), then sets a crate-private `Batch::intent` step carrying the store's clock; the writer records it first in the batch's transaction, so a start whose kind and id exist runs none of its ops: same payload, `IntentStart::Existing(record)`; another payload, `IntentPayloadMismatch`. A failing op rolls the intent back with it. A batch holding only the intent step is accepted, and `Registry::batch_storage_effect` counts it as growing storage.
- **Follow-ups and completion**: `Store::run_intent(kind, id)` and `Store::intent(kind, id)` find the home through the registry (`UnregisteredIntentKind` without a handler; `IntentNotFound` for an unknown or pruned id). A run refuses a target given twice (`IntentFailure::Handler` with `DuplicateIntentTarget`) and builds every follow-up batch before submitting any (a handler error or panic, caught, applies nothing), then submits one per target with an `Apply` step that inserts the applied record, keyed by the intent's ordinal and dated by the store's clock at commit (never before the intent's creation), before the ops; an existing record refuses the whole batch (`IntentAppliedAlready`), which the run treats as done. A target may be the flow's home. The same transaction prunes at most `INTENT_ROWS_PER_TRANSACTION` applied records older than `INTENT_APPLIED_RETENTION`. Completion is a bookkeeping write on the home's write connection that marks the intent by ordinal and prunes as many intents completed more than `INTENT_RETENTION` ago. `Store::prune_intents(name)` runs the same prunes in bounded transactions until none is left, for the maintenance tick. An intent older than `INTENT_RUN_WINDOW` by the store's clock is not run (`IntentFailure::Expired`); it and a flow whose handler keeps failing stay half done until an operator settles them.
- **Startup sweep**: `Store::open_with_intents(.., intents, clock)` runs it before returning; `Store::open` is the same with an empty registry. It first refuses the open (`StoreError::NoIntentHandler`, closing the store) when an open intent's kind has no handler, before any intent runs, then runs the open intents of `global.db`, then `queue.db`, by ordinal, a page of `INTENT_ROWS_PER_TRANSACTION` at a time. Only `store_intents` is read: account databases open only when a follow-up targets them. The report keeps the first `INTENT_SWEEP_FAILURES_REPORTED` failures and counts the rest (`IntentSweep::unreported`).
- **Replay**: `Store::replay` refuses a target that an open intent of `global.db` or `queue.db` may still reach (its handler's targets name it, or they cannot be read) and a home holding open intents (`StoreError::ReplayIntentOpen`), since a replay would restore a follow-up's ops without its applied record; a target holding any intent or applied record is refused as not empty (`ReplayTargetNotEmpty`).
- **Decision, readiness after a handler failure**: the store opens and reports ready. A failing or panicking handler leaves its intent open; the sweep records an `IntentFailed` (home, kind, id, typed `IntentFailure`) in `Store::intent_sweep()` and goes on with the other intents. One stuck flow must not stop all mail (AD-15 containment); the intent runs again at the next start or the next `run_intent`. Test: `a_failing_handler_leaves_its_intent_open_and_named_while_the_others_complete_and_the_store_opens`.
- **Matrix rows**, all in `crates/store/src/intent_tests.rs` unless named: Registry, `the_registry_refuses_a_kind_with_two_handlers_and_names_a_kind_without_one` plus the binary test and the types tests; Start, `a_start_commits_its_ops_and_its_intent_together_and_a_second_start_is_a_no_op` (payload mismatch and intent-only storage effect included), `a_kind_without_a_handler_is_refused_at_the_start_and_by_name`, `a_start_naming_another_handler_of_a_registered_kind_is_refused`, `an_intent_is_dated_by_the_store_clock_whatever_the_time_of_its_batch`; Follow-up twice, `a_follow_up_applied_twice_takes_effect_once`, `two_runs_of_one_intent_at_once_apply_each_follow_up_once`, `a_failed_follow_up_leaves_the_applied_ones_applied_and_a_rerun_completes_the_rest`, `a_failed_completion_leaves_the_intent_open_and_a_rerun_applies_nothing_again`, `a_flow_started_again_after_its_intent_was_pruned_runs_its_follow_ups_again`, `a_follow_up_may_target_the_home_of_its_flow`, `a_target_given_twice_fails_the_run_before_any_follow_up`; Crash after start, `the_sweep_completes_every_open_intent_in_creation_order_before_the_open_returns`, `the_sweep_reads_past_a_page_of_open_intents_in_creation_order`, `an_open_refused_for_a_missing_handler_runs_no_intent`; Sweep scope, `the_sweep_opens_only_the_account_databases_its_intents_name`; Handler failure, the decision test, `a_panicking_handler_is_reported_like_a_failing_one`, `an_intent_whose_payload_does_not_decode_stays_open`, `the_sweep_reports_a_bounded_number_of_failures_and_counts_the_rest`; also `an_intent_past_its_run_window_is_not_run_and_stays_open`, `completed_intents_and_applied_records_are_pruned_after_their_retention`, `run_and_lookup_of_an_unknown_intent_find_nothing`, `a_replay_is_refused_while_an_open_intent_may_still_reach_its_target`.
- **Forced kills** (`crates/store/tests/durability.rs`): the child registers `Beta` and the `GlobalNotes` and `QueueNotes` handlers and opens through `Store::open_with_intents` (so a kill during the start also cuts a sweep). One write in six is a flow: a note started in `global.db` or `queue.db`, fanned out to a random non-empty set of the loop's accounts and, half the time, to the other server database, then run; its start is acknowledged as `?i` before and `i` after the commit. After every kill the parent's open must leave no sweep failure, and every flow must be complete (intent completed, its note once in its home and once in each target); a flow whose start was not acknowledged may instead be wholly absent. After a run on a nearly full file system, the parent tolerates a sweep failure caused by the lack of space, as the child does, and then accepts that flow as pending (intent open, its note once in its home, at most once in each target). The full-disk filters walk the whole error chain and match the `VfsError` link itself, since a `StoreError` boxed as a follow-up's source shows in the chain as its box.
- **Also in this story**: the rustdoc link warnings (`lib.rs` Account databases, `retention.rs` `retain_oplog`) are fixed, and the PR tier of `scripts/check.sh` runs `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`.
- **Deferred** (`docs/stories/deferred-work.md`): production kinds and `serve` wiring of the sweep report; the maintenance tick calling `Store::prune_intents`; retries between starts, operator settling of expired or stuck intents and intents of a destroyed account, and the no-timeout handler contract; the wall-clock residual risk (a clock far ahead long enough to prune applied records, then set back). Closed: the 1.13 note on registering intents and the 1.15 item on adding intent flows to the forced-kill loop.

## Spec Change Log

## Review Triage Log

Iteration 0 (reviewers: blind-hunter, edge-case-hunter, verification-gap).

| # | Finding | Verdict | Evidence | Route |
|---|---------|---------|----------|-------|
| 1 | A restarted id meets old applied records and completes without follow-ups | high | key `(home, kind, id)`, retentions 30 and 60 days | patch (instance in key, retention order) |
| 2 | Intent dated by the caller's batch: backdated expires at once, future never expires | high | `record_step` | patch (store clock) |
| 3 | Replay drops applied records while intents are open | high | bookkeeping not logged | patch (refuse) |
| 4 | Same id with another payload answered `Existing`; handler type and home unchecked; duplicate targets swallowed | high | `start_intent`, `run_stored` | patch |
| 5 | Pruning only as a side effect; open intents kept beyond the declared retention | medium | `lifecycle.rs` | patch (`prune_intents`, honest declaration) |
| 6 | Format characters in ids; unbounded sweep report; intent-only storage effect | low | `IntentId::new`, `IntentSweep`, registry | patch |
| 7 | Durability full-disk match misses boxed sources; parent stricter than child | medium | thiserror boxed source | patch |
| 8 | Doc and hygiene slips | low | `lib.rs`, `intents.rs`, `check.sh` | patch |
| 9 | Untested: refusal before anything runs, paging, not found, record and completion failures, concurrency, home target, prune survivor, time clamp | medium | grep of tests | patch |
| 10 | No timeout around handler calls | low | synchronous handlers | reject (documented) |
| 11 | Rustdoc redundant link in the `Expired` doc | false | the PR-tier doc step passed | reject |
| 12 | Rustdoc gate in the same change | low | one commit per logical change | handled at commit time |
