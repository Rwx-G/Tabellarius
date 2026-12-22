---
title: 'Story 2.12, part 1: Keep an inbound message in a durable record until every account has it'
type: 'feature'
created: '2026-12-22'
status: 'done'
baseline_commit: 'cb44bcc'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** A message for several accounts needs several commits in several databases, and one `250`. Nothing yet holds such a message durably between the two.

**Approach:** Add the crate `queue` with its first tables: a record of `queue.db` that names the body in `queue/blobs/`, its envelope, and each account that must get a copy, with what became of it. The fan-out itself, which calls the delivery, is part 2.

## Boundaries & Constraints

**Always:**
- **Acceptance:** one call takes the bytes of a message, its envelope and its targets, and returns only once the body and then the record are durable, in the order of AD-8. The batch of the record is open to what its caller adds, so that part 2 starts its intent in the same transaction.
- **Key retired:** a body refused with `StoreError::QueueBlobKeyRetired` is sealed and written again before the commit, a bounded number of times.
- **Targets:** at least one, each account once, a bounded number, in a stable order; each with the tag of a plus-address if any. Their outcome is set once: delivered, or dropped with a reason. A second outcome that is the same changes nothing, another is refused.
- **Envelope:** the sender (which can be null), the recipients as given, `SMTPUTF8`, the `DSN` parameters, what identified the peer, and the id in the `Received` header. Every field is bounded by `types::limits`.
- **End:** a record closes in the commit of its last outcome, and loses its envelope and its body there. A `QueueBlobId` is never drawn twice, so nothing can start to use that body again: its file goes right after the commit. What a kill left behind goes at a later pass, as every unreferenced body does. The rest of a closed record is pruned after a retention of `types::limits`, by an op with an explicit cutoff.
- **Reading:** the records still open, in order and by pages; one record; its body into a writer. A body that is damaged or gone is an error that names the record, and never an empty message.
- **Disk reserve:** the acceptance grows storage and comes from outside, so it is refused under the reserve; outcomes and closing go on below it.
- **Registries:** ops, tables, lifecycle classes with their personal data, blob references, replay, seeds, spine tables: as each family does. The op log keeps the envelope until it is truncated: say it where the others say it.
- **Startup:** the time to open does not grow with the records that are closed.
- **Logs:** ids and pseudonyms only.

**Never:** no delivery, no intent kind, no outbound queue entry, no hold, no Delivery history, no setting, no command, no new dependency.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Accept | 2 targets; the most there can be; a body of 0 bytes and of the largest size | record and body durable before the return | N/A |
| Refused input | no target, one twice, too many, field too long | nothing written | typed error |
| Key retired while sealing | once; each time | written again; error after the last try | typed error |
| Kill | after the body, before the record; after the record; after some outcomes; after the last one before the file goes | no record and a body collected later; the record is there; the same outcomes; the file goes later | N/A |
| Outcome | same again; another; for no target; for a closed record | no change; refused; refused; as for an open one | typed error |
| Disk | under the reserve; full while the body is written | refused, nothing left; outcomes still pass | typed error |
| Body | altered, cut, missing, another record's | error that names the record | typed error |
| Account deleted meanwhile | its id is in a record | the record keeps it; part 2 drops the copy | N/A |
| Server DEK rotation with open records | - | bodies readable before and after; the old generation is kept while one needs it | N/A |
| Replay | op log from the start | the same rows | N/A |

</frozen-after-approval>

## Code Map

- `crates/store/src/blobs.rs` -- `write_queue_blob`, `open_queue_blob`, the collection and its references; `rotation.rs` -- what keeps a generation. A deletion right after the commit may need a function of `store`: it takes the id from the closing op, checks in the writer that nothing names it, and never lists the directory.
- `crates/store/src/{ops,registry,lifecycle,intents,maintenance}.rs`, `crates/types/src/{family,limits,intent}.rs` -- how a family is made and registered.
- `crates/directory/src/{ops,aliases}.rs`, `crates/alert/src` -- the closest models. `crates/tabellarius/src/{registry,replay_tests}.rs` -- where each family is assembled and replayed.
- `crates/store/tests/durability.rs`, `crates/store/src/seams.rs` -- the kill tests and the pauses they use.
- `layers.toml` -- `crates.queue` is there already.
- Spine: AD-4, AD-5, AD-8, AD-9, AD-17, AD-27. Story 1.15 and 1.16 specs.

## Tasks & Acceptance

- [x] Crate `queue` with the family, its tables and their registries.
- [x] Acceptance, outcomes, closing, reading, pruning in the maintenance.
- [x] Tests: one per matrix row, the replay, seeds of the fuzz target of the ops, a kill loop of the nightly tier that accepts, sets outcomes and closes.
- [x] `CHANGELOG.md` if a user sees anything, `docs/testing.md`, `docs/security/threat-model.md`, spine where it says otherwise than the code.

**Acceptance Criteria:** those of story 2.12 in `docs/prd/epics.md` that concern the record: durable before the return, closed after the last outcome with its body deleted, `QueueBlobKeyRetired`, registries and replay.

## Implementation Notes

- **The id of a record is the id of its body.** It is known before the commit, so part 2 can put it in the id and the payload of its intent, which `Store::start_intent` needs beforehand. The column `body` is apart from `id`: it is what the blob collection reads, and it is `NULL` once the record is closed.
- **Order:** a hidden `position`, allocated by SQLite, is the order of acceptance and the cursor of the pages. The wall clock is neither.
- **Targets** are kept in the order of the account ids. That is stable, shows an account given twice, and needs no column. The tag goes with the outcome.
- **Their bound** is the product of the recipients of a message and the targets of an Alias, so a message within the other limits is never refused for the accounts it leads to.
- **The size of a body is not bounded here:** whoever receives the message does that. The test of the largest one uses the 150,000,000 bytes an Operator may set, and room for headers.
- **The last outcome is found in `prepare`**, which writes the closing time into the op, so the replay decides nothing. A partial index of the targets that wait makes the question cheap for a record with thousands of them.
- **Acceptance takes a closure** that gets the id and the batch, and commits it with `submit` or `start_intent`. A success is checked: when the record is not in `queue.db`, as when the intent existed already, `accept` returns `NotCommitted`. An error never says that no record exists: the closure may fail after its commit.
- **A failed commit** deletes the body at once only when `StoreError::nothing_persists` (new): a refused batch, a failed op, a rollback. A commit whose last sync failed is whole in the WAL, and a server that stops there starts with the record: a test does that, with a sync of the WAL that a new seam of `vfs` makes fail. Its body is left to the collection, and so is that of a store that closed or a writer that stopped.
- **The envelope of a row** has its version as first byte: the rows of the open records outlive an update. A fixture pins the bytes, and a version this build does not know is an error of its own.
- **`set_outcomes`** says whether the record is closed now, whoever closed it, and deletes the body whenever it is. A flow makes the same call again as a whole, and an empty list asks the same question. `INBOUND_TARGETS_PER_COMMIT` outcomes go in one commit. An error leaves the commits before it, which the next call finds set.
- **A record that closes while its body is read** is told as closed or absent, not as damaged: when the reading fails, the state is asked again.
- **`Store::delete_queue_blob`** is new: it deletes one queue blob without the grace, once the queue writer checked that no row names it. One deletion at a time waits for the writer, and the others wait for it without a thread of the pool. It does not take the publishing lock, nor does the collection for a queue blob: only account blobs are sealed again in place. Since a file can now go between the listing and the reading of a retirement, the scan of the generations takes a file that is gone for one that needs no key.
- **Pruning** goes in the order the records closed. The op names the last one it deletes, by the time it closed and its position, so records of the same millisecond can be split. A commit takes at most `INBOUND_RECORDS_PER_PRUNE` records and `INBOUND_TARGETS_PER_COMMIT` targets, or one record that has more. The retention is `INTENT_RUN_WINDOW`: a flow that is still run finds its record, and learns that it is closed.
- **The statements** are in one module, `sql.rs`, whose list the test of the query plans goes through, so a new one is explained too. The two of the blob collection come from `store`.
- **`Outcome`** has two reasons for a dropped copy, those the delivery can meet: a closed account and one that is gone. Another one is a code more.
- **`CHANGELOG.md`** has no entry: nothing calls the crate before part 2, so no user sees anything.
- **Measured** in the CI image on a development machine, December 2026. A record for two accounts with one recipient takes about 570 bytes of `queue.db`, its op included, and each outcome about 60 bytes of op log. The release binary accepts its first connection after 31 to 44 ms with 1,900 closed and 100 open records in the reference data set. 40 forced kills take 8 to 15 seconds and left 78 to 100 records open in four runs, about half of them with an outcome already.
- **The longest commits left**, in a release build on the same machine, five runs each: the acceptance of the largest record, 12,800 targets whose tags and envelope are all at their limits, takes 73 to 85 ms, and 23 to 26 ms with tags of four bytes. 1,000 outcomes take 22 to 45 ms, pruning the largest record 13 to 16 ms, and 256 records with three targets each 5 to 8 ms. An ordinary commit takes about 5 ms there, most of it the sync.
- **Startup:** nothing of the crate runs when the store opens. The test of the query plans keeps every statement of the crate and the two questions of the blob collection on an index, so closed records slow none of them.
- **The guards were broken one at a time**, in a copy, those of the review too, and each time a test failed. The two `CHECK` constraints of `inbound_records` were not: no op can break them, so no test does.

What part 2 has to know:

- **`accept` runs in a task of its own**, which the end of the session does not stop. Dropped before its batch is queued, it leaves a body to the grace of the collection. After that the commit goes on, and the record is delivered although the sender got no reply.
- **The intent starts in the closure of `accept`**, with `Store::start_intent`, under an id made from the id of the record. Only `Ok` allows `250`; any other answer is a temporary error, and the sender may then make a second copy.
- **`NoSuchRecord` means done.** The record starts in the commit of its intent, so one that is absent was closed and pruned. A flow that never expires meets it, or one whose record closed while the clock was behind.
- **A damaged or missing body keeps its record open, on purpose:** the message was acknowledged, and the record is the trace of the loss. Part 2 raises the alert, and decides with it when the outcomes are set.
- **`set_outcomes` is made again as a whole** after a failure or a stop. `true` says that the record is closed and that nothing is left to do.

## Spec Change Log

- **Disk reserve.** The refusal under the reserve (FR-64) cannot be made here: nothing in the store reads the free space, and the reserve is a setting of story 12.2. What that story goes by is in place and tested: acceptance is declared to grow storage, outcomes and pruning are declared not to. A disk that is really full is tested: the message is refused, nothing is left of it, and the outcomes of the others still pass. Story 12.2 has to make its check before the body is written too, since a body takes its room before the batch exists.
- **Backups.** The immediate deletion of a body could take it from a backup set being made. No backup exists yet, so the rule is in AD-26 and in the criteria of story 12.4.

## Review Triage Log

Loop 1 (2026-12-22): Blind Hunter (B), Edge Case Hunter (E), Verification Gap (V). No reader found a way for a normal run or a plain crash to lose an acknowledged message, or personal data in a log.

| Finding | Decision |
| --- | --- |
| E1, B2, V8: `accept` says yes when the closure committed nothing (`IntentStart::Existing`) | patch: a success without the record is an error |
| V10: "on an error no record exists" is false when the closure fails after its commit | patch: say what holds |
| E2, B6: the body is deleted after a commit whose end is not known, and recovery may bring the record back | patch: at once only after a definite refusal, else the collection |
| B1: the envelope of a row has no version | patch |
| E4, B3, V12: a prune is bounded by records, not by rows, and `set_outcomes` by nothing | patch |
| B4: a dropped `set_outcomes` leaves the body, and running it again does not release it | patch: released whenever the record is found closed |
| B4: a dropped `accept` leaves the body for the grace of the collection | the caller's: said in the documentation, and part 2 runs it in a task that the end of the session does not stop |
| E3, B7, V9: a record that closes during `read_body` is told as damaged | patch |
| B5: each deletion holds a thread of the pool while it waits for the writer | patch: one waits at a time |
| B9: the deletion takes a lock only account blobs need, inside the writer | patch |
| E5, B8: a closed record can be pruned while a flow still runs, by a clock behind the mark or a flow that never expires | patch: absent means finished, since the record and its intent start in one commit; said where part 2 reads it, and tested |
| E6: a line of the kill loop cut by the kill | patch |
| E7: a backup may name a body that closes meanwhile | patch: the story that makes backups, since none exists yet |
| V1 to V7, B11, B12 | patch |
| B10, V11: two documents claim more than the code does | patch |
| A damaged body keeps its record open | kept: the message was acknowledged, so the record stays as the trace of the loss; part 2 raises an alert for it |

## Design Notes

- **Why one record and not one per account:** the body is stored once, and `250` waits for one commit.
- **What closes the record** is its last outcome, so no state exists in which every account has its copy and the message waits for another step.
- **Part 2** adds the fan-out intent in the range of `delivery`, its handler, the retry of what failed, and the reply on port 25.
- **Working rules.** The orchestrator owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash and `TABELLARIUS_TARGET_VOLUME` set to the volume named in the brief, and do not edit a script while it runs. Files stay LF, without U+2014 or emoji, and no file has a name Windows refuses. Nothing is deferred: finish it or report it. Break each guard once to see a test fail.
- **Shared machine:** other lanes and other projects run beside this one. Use the volume of the brief alone, stop your own processes by PID, and do not let a test depend on how fast the machine is.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `sh scripts/check.sh audit` -- expected: exit 0
- `TABELLARIUS_KILLS=40 sh scripts/check.sh kills` -- expected: exit 0
- `sh scripts/check.sh startup` -- expected: exit 0
