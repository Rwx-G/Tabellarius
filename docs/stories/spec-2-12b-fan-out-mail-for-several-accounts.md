---
title: 'Story 2.12, part 2: Fan out a message to every account it leads to'
type: 'feature'
created: '2026-12-23'
status: 'in-progress'
baseline_commit: '02cdb62'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** A message for several accounts can be kept in one durable record, and nothing takes it from there to the accounts. Port 25 still answers `452` from the second account on.

**Approach:** Accept such a message with one record and one intent in the same commit, answer `250`, then give each account its copy through the one delivery pipeline, once, whatever stops the server in between.

## Boundaries & Constraints

**Always:**
- **Paths:** one account, however many recipients lead to it: the direct delivery, without a record. Two or more: the record, then `250`, then the fan-out. The peer waits for the record, never for an account.
- **One flow:** the intent starts in the batch of the record, under an id made from the id of the record. Its kind is one of `delivery`, registered with its handler as AD-27 asks. It is tried at once after the reply, then at each run of the maintenance and at each start.
- **Once for each account:** the commit that adds the copy to an account records there that this step of this intent is applied. Run again, whatever was done, it adds nothing. An account named by several recipients has one copy, with the tag of the first one that leads to it.
- **Same bytes:** a copy is byte for byte what the direct path stores for that sender and that account: `Return-Path`, `Received` as it was when the message came, the message. It never says which other accounts got it.
- **One account cannot hold the others:** a target that fails for now is tried again, and the others get their copies meanwhile. A closed or deleted account is an outcome, `Dropped` with its reason, and nobody is told: the message was acknowledged (AD-8).
- **Never lost in silence:** between a loss and a second copy, the second copy. A flow does not stop being tried because it is old. A record whose body is damaged or missing stays open and raises an alert that names no address; so does a record that waits for longer than a limit of `types::limits`.
- **Bounds:** the fan-outs run through the turns of the one `Delivery`, so their memory is counted with the rest; how many flows run at once is bounded; a record with the most targets there can be stops neither direct mail nor the maintenance. The intent and its payload stay small whatever the number of targets.
- **Stop:** a stop does not wait for the fan-outs beyond the drain deadline; what is left goes on at the next start.
- **Session:** the recipients of a transaction may lead to several accounts, an Alias to all of its open ones, up to the limits of the record. The temporary refusals of story 2.10 for several accounts go.
- **Acknowledged late:** once the data is complete, the end of the session stops neither the acceptance nor the first run of the fan-out.
- **Logs and metrics:** one line for each record, accepted then done, with its id and its counts, no account, no address; the records that wait are a gauge.

**Never:** no outbound copy, no forward, no Sieve, no quota, no Delivery history, no report to the sender, no new dependency.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| One account | one recipient; several; an Alias with one open account | direct delivery, no record | N/A |
| Several | two recipients; an Alias; an Alias and one of its accounts; the most there can be | one record, `250`, one copy in each, record closed, body gone | N/A |
| Kill | before the record; after it, before the reply; after some accounts; after an account, before its outcome; after the last outcome | nothing, or a body for the collection; every copy once after the start; the same; no second copy; closed | N/A |
| Account | closed or deleted between the `250` and its copy; not ready yet; its database refuses writes | dropped with the reason; tried again; tried again, the others served | alert when it lasts |
| Body | damaged, missing | the record stays open, no copy cut short | alert |
| Commit of the record | refused; outcome unknown | `451`; `451`, and copies perhaps, never a loss | N/A |
| Peer leaves | after the end of data | as if it had stayed | N/A |
| Applied record pruned | server stopped for months with a flow open | the copies are made; one may be there twice | documented |
| Server full of flows | many records with many targets | direct mail and small messages go on | N/A |

</frozen-after-approval>

## Code Map

- `docs/stories/spec-2-12a-keep-an-inbound-message-in-a-durable-record.md` -- "What part 2 has to know".
- `crates/queue/src/inbound.rs` -- `accept`, `set_outcomes`, `open_records`, `read_body`. Its `Envelope` lacks what `Received` says of TLS: nothing is released, so its version 1 may change in place.
- `crates/delivery/src/pipeline.rs` -- `deliver`, and the one builder of the op, whose batch has to take the applied step too.
- `crates/store/src/intents.rs` -- handlers, applied steps, sweep, expiry. `crates/directory/src/accounts.rs` -- the one flow there is, that of an account.
- `crates/types/src/intent.rs` -- the range of `delivery`, 0x01xx.
- `crates/smtp/src/session.rs` -- `rcpt`, `Message`; `crates/tabellarius` -- who implements `Deliver`.
- `crates/{delivery,queue}/tests/durability.rs` -- the kill loops. Spine: AD-8, AD-27, AD-28.

## Tasks & Acceptance

**First half, without port 25:**
- [x] `crates/delivery` -- the acceptance of a message for several accounts, the intent, its handler, its first run; registered in the binary.
- [x] Alerts, gauge, maintenance, startup sweep, bounds.
- [x] Tests -- one per matrix row that needs no session, the kill loop of the nightly tier with the fan-out, the replay.

**Second half, once port 25 is served:** the orchestrator says when.
- [ ] `crates/smtp`, `crates/tabellarius` -- several accounts in a transaction.
- [ ] The kill loop with a peer that sends to one and to several accounts; end to end with the peer MTA.
- [ ] `CHANGELOG.md`, `docs/testing.md`, `docs/security/threat-model.md`, spine.

**Acceptance Criteria:** those of story 2.12 in `docs/prd/epics.md`.

## Implementation Notes

First half.

- **One thing to call.** `Reception::receive` chooses between the direct way and the record, and nothing else does. It returns `Receipt`, after which the message may be acknowledged, or an error whose `is_temporary` tells `451` from a refusal. `Delivery::deliver` stays for what has one account by nature (notifications, imports).
- **The copy and the applied step in one commit.** An `IntentHandler` gives ops made from its payload and runs before the store is open; a copy takes reading a body, reading its MIME and writing a blob. Rather than hand the building of `DeliverMessage` to the store, the store got a second sort of kind, `OwnedFlow`: it keeps the intent and the applied records, and `delivery` runs the flow. The one private `commit` of the pipeline submits either the batch alone or the batch with the applied step, so `delivery` stays the only builder (AD-28).
- **Same bytes.** Both ways put a message together with the same code, from the same trace. The lines of `Received` are kept in the envelope, not computed again: what TLS was and when the message came are known only then. The size is there too, so that the memory of a copy is counted before its body is read. The version of the envelope stays 1, nothing being released.
- **A body that is not of the size announced is refused** when it is recorded, so what is acknowledged is what was sent.
- **Flows at once.** Two workers (`FAN_OUTS_AT_ONCE`), each with one copy at a time. A copy asks for its turn as a delivery does, and the turns are given in the order they are asked for, so direct mail waits for two copies at most whatever the number of records, those that hang aside. A flow gives up its worker after 16 copies (`FAN_OUT_COPIES_PER_TURN`), whose outcomes are one commit, or once its turn lasted as long as one copy may, and goes last again: a message for two accounts does not wait for one for ten thousand. No body is kept between two copies; it is read again for each.
- **Two lines in memory**, 1024 records of some bytes each. One has the records just accepted, until an account does not take its copy; the other has those tried before and those a pass finds. One worker prefers each and takes from the other when its own is empty. A new record that finds its line full is in `queue.db` anyway: the pass that looks for open flows comes back as soon as that line is empty. A pass that finds the other line full waits for room, and never calls for another pass.
- **Tries are spaced out.** A record left open waits 10 seconds, then twice as long each time, up to 10 minutes (`FAN_OUT_RETRY_FIRST`, `FAN_OUT_RETRY_MAX`): that is also how late a copy may come once its account is well again. It is in memory, so a server that starts tries at once. What is remembered of a record takes some hundred bytes, for 16,384 of them; past that, the others are tried together every 10 minutes and only counted.
- **A copy has 60 seconds** (`FAN_OUT_COPY_TIME_MAX`) from the moment it has its turn: what it waits for behind other mail is no fault of its own, and it keeps its place there. It runs in a task that owns its memory, its place and all it has in hand. Past its time the worker goes on with the next account and the task does not stop: if it ends after all, the next try finds the step applied. The question whether an account has its copy runs the same way, with the same time.
- **What a copy has in hand** (`holds.rs`) is one rule for four things: a place among the copies made at once (three, `FAN_OUT_COPIES_HELD_MAX`), the body of the record while it is read, the one place of the large copies (`FAN_OUT_LARGE_COPIES_HELD_MAX`), and the account while it is asked or written. A copy waits for a thing while somebody still waits for one of the copies that have it, and is refused at once, as one that took too long, when nobody does. So an account or a body that hangs holds one place and one thread, however many records lead to it and however often they are tried, and each of those records is left open without a wait. The marks alone would need a second rule for the places and a third for the large copies, with a worker that waits behind three copies that hang; here all follow from the one. The price is that two copies never go to one account at the same time, whose commits one writer makes one after the other anyway.
- **What copies that hang take from the rest.** Three distinct accounts or bodies that hang at once stop the fan-out: that is a disk that does not answer. The records are left open at each try and have their alert after 15 minutes; one place stays with direct mail. A large copy that hangs keeps the other large records for several accounts open, small ones go on. It leaves a place to large direct mail, but not all of the memory: the large messages share 176 MiB, and one of more than about 2 MiB needs its size and 128 MiB while it is read. Behind a copy that hangs once it is read, which holds its own size, such a message passes if both together are at most 48 MiB. Behind one that hangs while it is read and is as large itself, at most those below some 0.7 MiB pass. The others wait until the copy ends or the server restarts.
- **The applied step is asked for first** (`Store::owned_applied`), before the body and before the state of the account. A copy that was made is `Delivered`, whatever became of either. Before a closed account is recorded as dropped, the question is put again behind every commit its database was asked for (`Store::owned_applied_at_last`). A copy that took too long keeps its account in hand, so the question waits for no such copy; but a commit may also end without an answer (`StoreError::CommitUnknown`), and be there all the same.
- **A body that is lost does not end the turn:** the accounts that need nothing of it get their outcome, the others keep the record open.
- **No detached task.** The workers are polled in the one background job of the supervisor, which the stop drops. The copies and the acceptances run in tasks of their own, kept in two sets: `Reception::finish`, during the drain, waits for the acceptances, then stops the copies and waits until each has let go of the store. It does not wait for a disk: what a copy was doing on a thread ends there or with the process, and the next start makes the copy, unless it finds its step applied.
- **A target that fails** is left for a later try, the others go on. The flow is never given up.
- **A flow whose payload is not read** fails alone: the page of `Store::owned_flows` gives its id beside the others, and it has an alert.
- **Why a copy fails** is one of the classes of `Cause`. The log gives it once for each record and cause, with what the system said of a file, and the alert gives the last one. The error itself is in neither, for it may name an account. A body is lost when it is missing or is not what was sealed (`StoreError::is_blob_damaged`); a key that is not here or a format of another build is a body that cannot be read for now. A full disk is told as one whether a blob or a database met it.
- **Alerts.** A lost body raises one at the end of the try that found it; a record that waits raises one after 15 minutes (`INBOUND_WAIT_ALERT`), by the wall clock or by the monotonic one since this process first saw it, whichever is longer. It is the alert of an intent left open, named by the record. It is cleared when the flow is complete, with everything the process remembers of the record and without an await in between. At most 64 are named, and an alert counts the others, so that a broken disk does not fill the alerts of the server. Each pass raises them again, for the server may have had no room for one, and clears what an earlier run left about a record that is counted now. The one that counts is not cleared while a record that is late was not tried yet in this run. Another one says that `queue.db` did not give the flows for more than a minute.
- **Gauge.** `Reception::open_records`, read from memory: counted by each pass and followed in between. A count waits until no commit that opens or closes a record is on its way to the gauge, and those wait for the count, so a record is counted once. The price is that the acceptances wait for one indexed count every 10 seconds. `Reception::copies_in_hand` counts the copies being made, those that hang included: one that stays above zero tells of a disk that does not answer. `Reception::records_in_turn` counts the records in memory that wait for a turn or have it.
- **A commit known to have succeeded is a success.** `accept` believes its caller's commit when the record cannot be read back. The one case where a message is refused and may have a record is `StoreError::CommitUnknown`, which `ReceiveError::NotRecorded` names.
- **The turn of an acceptance** is waited for in the future of the caller; the task starts with it.
- **The startup gate** has real open flows among its records now, so it is timed with the first fan-outs running.

## Spec Change Log

- 2026-12-23: the spec asks for a handler of the intent. There is none: the kind is registered as an `OwnedFlow` (Implementation Notes). The test that no kind is without a handler counts it as one.
- 2026-12-23: "at each run of the maintenance" is a job beside it, at the same interval, so that a long fan-out does not hold the maintenance and is not held by it.
- 2026-12-23, review: a record left open is not tried at each run of that job any more, but after a pause that grows up to 10 minutes. The first try of a start is still at once.
- 2026-12-23, review: the kills ran at 100 in its verification, not 40.
- 2026-12-23: the gauge is exposed by `delivery` and not in the metrics yet, whose code belongs to story 2.10 meanwhile.
- 2026-12-23, second reading: the frozen block bounds the copies by the turns of the one `Delivery`. They have limits of their own besides (Implementation Notes, "What a copy has in hand"), so that those that hang leave turns to direct mail.

## Review Triage Log

Second reading of the first half, after its corrections, 2026-12-23 (R: reader):

| # | Finding | Verdict | What is done |
|---|---|---|---|
| R1 | A copy that hangs in the sync of its blob has given its place back and keeps a thread: each new try takes another, until the pool has none | patch | A copy past its time goes on in a task that keeps all it holds until it ends; nobody waits for it |
| R2 | Three copies that hang, of one account or one body, stop the whole fan-out | patch | No other copy begins for an account, or from a body, that one of them still holds |
| R3 | Copies that hang take all that large direct mail needs | patch | One large copy at a time |
| R4 | Each record that leads to an account that hangs costs a worker the whole time limit, and the pass waits behind them | patch | With R2 such a record is left open at once |
| R5 | The time limit counts the wait for a turn behind direct mail | patch | It starts with the turn |
| R6 | A key that is missing or a format this build does not know passes for a damaged body | patch | Both may be read later, and are no loss |
| R7 | `queue.db` that hangs raises no alert | accepted | Nothing is accepted then either, and the watchdog, which probes the writers, restarts the server |
| R8 | Two accounts that hang while they are opened keep the others from being opened | accepted | As R7: a disk that does not answer, older than this story |
| R9 | A full disk met by a database is not told as one | patch | In `StoreError::is_disk_full` |
| R10 | A closed account whose database cannot be opened keeps its record open | accepted | Whether it has its copy cannot be known. The alert says so, and story 12.3 gives the Operator the way to end it |
| R11 | Four gaps in the bookkeeping of the tries and of the alerts | patch | Each closed |
| R12 | Two tests may pass without having looked; none holds two copies of one account | patch | They wait for what they look for |

First half, 2026-12-23 (B: blind, E: edge cases, V: verification). No reader found an order of commits that loses a copy or makes two.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| B1, E1, V | One intent that does not decode hides all the flows after it, with one log line | patch | Each row has its own result; an alert for it; the others go on |
| B2 | Recordings whose callers left pile up while they wait for a turn | patch | The turn is taken in the future of the caller, before the task |
| B3, E10 | The records of an account that fails are read again at each pass, and delay those of the others | patch | New records have a worker that prefers them; the tries of a record are spaced out |
| B4 | Two copies that are held stop every fan-out | patch | A time limit for each copy; the applied step makes a late commit harmless |
| B5, E5 | An alert raised for a flow that has ended, and its place never given back | patch | |
| B6, E2, E9 | The applied step is asked for after the body and the state of the account | patch | It is asked first: applied means delivered |
| E3 | A lost record cannot be ended, and refuses a replay | story 12.3 | The record is the trace of a loss, and no replay runs in production yet: the criterion is with the story that repairs |
| B7, E8 | A commit known to have succeeded is answered as a failure when the check after it fails | patch | |
| B8, V2 | The test of the turns of a large record cannot fail | patch | |
| B9, E4 | A clock that was ahead hides a record that waits | patch | |
| E6 | Nothing says why a copy fails | patch | |
| E7 | A restart ends the alert that counts, then raises it again | patch | |
| B10, E11, V | The gauge is off by one between two passes | patch | |
| V1 | No kill lands in a run that resumes a flow | patch | The most important one |
| V3 to V9 | Behaviors no test holds | patch | The drain comes with port 25 |
| V10 | The nightly job was not given the time | patch | |
| V | `cut` may meet a file that goes; AD-27 on the startup; "as a power cut" | patch | |

## Design Notes

- **Why the record and not one intent for each account:** `250` waits for one commit, and the body is stored once.
- **Expiry.** The rule of AD-27 lets a flow expire so that a step is never applied twice after its applied record was pruned. Here the message was acknowledged, so a second copy after months is the lesser harm. Say so in AD-27.
- **Working rules.** The orchestrator owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash and `TABELLARIUS_TARGET_VOLUME` set to the volume named in the brief, and do not edit a script while it runs. Files stay LF, without U+2014 or emoji, and no file has a name Windows refuses. Nothing is deferred: finish it or report it. Break each guard once, in a copy built with `CARGO_INCREMENTAL=0` in a target directory of its own that you empty afterwards.
- **Shared machine:** other lanes and other projects run beside this one. Use the volume of the brief alone, stop your own processes by PID, and do not let a test depend on how fast the machine is.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `sh scripts/check.sh audit` -- expected: exit 0
- `TABELLARIUS_KILLS=40 sh scripts/check.sh kills` -- expected: exit 0
- `sh scripts/check.sh startup` -- expected: exit 0
