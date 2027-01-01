---
title: 'Story 5.2: Queue outbound mail durably through delivery::submit'
type: 'feature'
created: '2026-12-31'
status: 'done'
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-2-12a-keep-an-inbound-message-in-a-durable-record.md'
  - '{project-root}/docs/stories/spec-2-12b-fan-out-mail-for-several-accounts.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Nothing keeps a message that leaves, so none can be accepted for sending.

**Approach:** `delivery` takes a submission, splits its recipients and commits it once in `queue.db`: the message, a Delivery record for each recipient, and for the local ones the inbound record and fan-out of story 2.12. `queue` says what is due and records what each attempt gave. The criteria of story 5.2 in `docs/prd/epics.md` apply; `queue` is there since 2.12.

## Boundaries & Constraints

**Always:**
- **Order.** Body written and synced, then one commit, then the answer (AD-8). A body whose key retired is written again, as for inbound. Once it has its turn, a submission goes on without its caller.
- **One body.** The message has the id of its body in `queue/blobs/`; an inbound record of the same commit has the same id and body. Every recipient shares it. The commit that drops the last name releases the file.
- **Bytes.** The body is the text as submitted. The `Received` lines stay in the envelope, and each way out puts them above it. The address of the client is never in the outbound rows.
- **Recipients** are resolved on one directory snapshot: a Hosted domain is local, never queued for outside. Two with the same `AddressKey` are one. One that cannot be taken refuses the whole submission, names its place in the list, and nothing is stored.
- **Local ones** go through `FanOut`, even for one account: its applied step makes the copy idempotent. They come with empty `ServerFindings`, so only the layers of the account judge them. The open record limit of 2.12 applies.
- **Delivery record:** one for each message and recipient, its `DeliveryId` never drawn again. `submitted` and `queued` are in the commit of the message. A local recipient ends in the commit of the last outcome of its accounts: `delivered` if one has the copy, else `dropped`.
- **Attempts.** A claim holds the due recipients of one message in one domain, in memory: a restart forgets it. Its results are one commit. Each names the try it is of, so the same results again change nothing.
- **Schedule,** from the end of the attempt: 5, 15, 30 minutes, 1 hour, then every 2 hours, never past the expiry. `prepare` writes the time into the op. At the expiry a recipient is not claimed any more: it ends as `expired`.
- **End.** The message closes in the commit that ends its last recipient, and loses envelope and body.
- **Retention.** A closed message goes with its records and events 30 days after it closed, by an op with an absolute cutoff, in bounded commits. An audited setting allows 7 to 90 days. An open message is never pruned.
- **Limits** in `types::limits`; turns of its own, so that an inbound burst holds no submission up, with their memory in the peak budget. Only a submission is for the disk reserve to refuse: results, expiry and pruning never are.
- **Logs** have ids and counts, no address.

**Never:**
- SMTP, the check of a sender, limits by identity (5.3); a worker, MX or metrics (5.4); another origin than `IdentitySubmission`; a hold.
- An empty table or column for a later story, a `CHECK` that lists codes, a journal row named by an op.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| External | 2 recipients in 2 domains | one message, two records, both due now | N/A |
| Local | one account; an Alias of three | copies once each, `delivered`, closed | N/A |
| Mixed | local ends first; external ends first | body kept until both ended | N/A |
| Recipient refused | unknown or closed; reserved without postmaster; address literal | nothing stored | permanent; temporary; permanent |
| Local, room full | 4,096 open inbound records | nothing stored | temporary; external mail passes |
| Commit | refused; outcome unknown | no message; perhaps one | both temporary |
| Kill | before the commit; after it, before the answer; after some copies | nothing; the message, once; no second copy | body left to the collection |
| Attempt | deferred; delivered; refused | next time; ended; ended `bounced_sync` | N/A |
| Results given twice | the first commit answered or not | one event, one step of the schedule | N/A |
| Claim dropped | without results | due again after a minute | N/A |
| Expiry | next time past it; claimed as it passes | `expired` at the expiry; the results count, a deferral expires | N/A |
| Disk full | body or commit | refused, nothing left; earlier mail stays | temporary |

</frozen-after-approval>

## Code Map

- `crates/queue/src/`: `inbound.rs` (`accept`, `set_outcomes`, `release`: the write, commit and release code to share), `ops.rs` (next variant 4; `SetInboundOutcome`), `message.rs` (`Envelope`, `Notify`), `sql.rs`
- `crates/delivery/src/`: `reception.rs` (`record`, `StorePermit`, `finish`), `fan_out.rs` (`begin`, gauge), `outgoing.rs`; `crates/directory/src/snapshot.rs` `resolve`
- `crates/store/src/`: `owned_flows.rs`, `blobs.rs` `delete_queue_blob`, `tx.rs` `allocate`
- `crates/types/src/`: `limits.rs` (`DELIVERY_HISTORY_RETENTION`), `lifecycle.rs`, `id.rs`, `address_key.rs`
- `crates/tabellarius/src/`: `maintenance.rs`, `settings.rs`, `registry.rs`, `replay_tests.rs`; `crates/store/tests/{fixtures/ops,lazyfs}`; `scripts/check.sh`

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- `DeliveryId`, limits, schedule, lifecycle event
- [x] `crates/queue` -- tables, ops, API; `SetInboundOutcome` ends the local recipients of its message
- [x] `crates/delivery` -- `Submissions`, wired to the fan-out of `Reception`
- [x] `crates/tabellarius` -- wiring, drain, expiry and pruning in the maintenance, setting
- [x] tests -- each row of the matrix; query plans; replay with mixed ops; fixtures; fuzz seeds
- [x] `crates/delivery/tests/submission_durability.rs`, `scripts/check.sh` -- the loop below, in `kills` and `powerloss`
- [x] `docs/testing.md`, `docs/security/threat-model.md`, `CHANGELOG.md`, spine AD-4, AD-8, AD-13

**Acceptance Criteria:**
- Given mixed submissions (external, local, both), attempts and prunes, some on a full disk, when the process is killed or the power cut, then every submission that returned `Ok` is there once, with all its recipients and its bytes; any other is there once and whole, or not at all; no account has a copy twice; no result that was answered is lost; every message without a waiting recipient is closed; the collection leaves the bodies of open messages and no other
- Given one kill placed between the commit and the answer, and one between two local copies, when the server starts again, then the first message is there once and the second reaches every account once
- Given a store of the version before with open inbound records, when it opens, then they are delivered and mail can be submitted
- Given 100,000 closed messages, when the server starts or claims, then neither takes longer than with none

## Implementation Notes

**Where things are.** `queue`: `outbound_message.rs` (types and codes), `outbound_ops.rs` (tables and ops), `outbound.rs` (submit, reads, pruning), `claims.rs` (`Outbound`). `inbound.rs` keeps the write, the commit and the release of a body, which both kinds share. `delivery`: `submissions.rs`, made by `Reception::submissions`, which shares its directory and its fan-out and has turns of its own.

**Choices.**

- *Claims are in memory.* The key is the message with the domain. A restart forgets them, so what was claimed is due again. A claim that ends with a recipient without result keeps the whole share away for a minute; those of it that were deferred are due later anyway.
- *`SetInboundOutcome` has a second payload version* with the time of the outcome, which `prepare` sets: `apply` needs it for the event of the local recipients. The first version is still read.
- *The 8-bit flag* is seen while the body is written, and is in `OutboundEnvelope`, not in the `Envelope` a caller gives: no caller can get it wrong.
- *Findings.* A submission is judged by no server layer. Its inbound record has the default findings, encoded: an empty value would be logged as lost.
- *A Hosted domain* is resolved with the domain of the `AddressKey`, so an address with a final dot stays here too.
- *`SubmitError::Unknown`* is given whenever the store does not say that nothing persists: also when its writer had stopped before, when the message is in fact not there.
- *Expiry* goes by `Store::prune_time_unix_ms`, as the pruning does: a clock that runs ahead for a moment gives nothing up. A clock that is set wakes nobody: the worker of 5.4b asks again after a while, even when `next_due` gives nothing.
- *Memory.* The submissions have a line in the peak of the budget. It fits since the largest `smtp.inbound.max_message_size` is 140 MB. `STORE_BLOCKING_THREADS` grew by two for each submission stored at once.

**For later stories.** `OwnCause` has the causes 5.4b names; later stories add theirs with new codes. The commit closure of `queue::submit` takes ops of other families; `Submissions` gives it none yet (5.12).

**Limits.** Each claim looks at the first and the last row of every domain that waits. The test of an older store drops the new tables of a store this build made; it is no file of the older build. That 100,000 closed messages slow no claim is shown by the query plans, not by a time; the startup tier has them in its data set.

**Found by the tests.** `tracing` takes a field named `message` for the text of the line: the id of a message is logged as `outbound`. SQLite chose the index of the close for the expiry, which reads all that waits: the statement names its index.

## Spec Change Log

| Date | Change | Why |
|------|--------|-----|
| 2026-12-31 | `finish` takes results for some recipients of a claim. Each call is one commit, and the others stay claimed. | 5.4b commits after each transaction |
| 2026-12-31 | Indexes of `delivery_records` from the start: by recipient, by submitter and by time, each in the order of `submitted_at` and `id`, and by status | the searches of 5.11 |
| 2026-12-31 | The `detail` of an event has the try, the code, the enhanced code and the command answered. An `Answer` is a reply of the receiver or a cause of our own, from a closed enum. An expiry keeps the last answer. | 5.4b, 5.10 and 5.11 read them |
| 2026-12-31 | The envelope says whether the text has 8-bit bytes. `SubmitError` tells an unknown outcome from "nothing stored". | `8BITMIME` in 5.4b; the reply of 5.3 |
| 2026-12-31 | Counts of the waiting and the due recipients, by an index | the gauges of 5.4b |
| 2026-12-31 | The largest value of `smtp.inbound.max_message_size` goes from 150 to 140 MB; the default stays | the turns of the submissions were not in the peak of the memory budget |
| 2026-12-31 | "Later tables": attempts named by try and number; known recipients of 5.12 | the specs of these stories |
| 2027-01-01 | **Schedule** (frozen, approved): the expiry counts from the later of the submission and the recorded time of the store. A next attempt further away than the longest pause is due. A deferral ends a recipient only if the aged time of the store says so too, and a recipient without an attempt has one while only the clock says that its time is over. | a clock that is wrong ended mail untried |
| 2027-01-01 | **Attempts** (frozen, approved): `Claim::release` gives a claim back without the pause of a minute | the host of the domain takes no other connection |
| 2027-01-01 | `next_due` takes the `now` and the `skip` of `claim`. `SubmittedMail::when_ended` is told how the submission ended, whether or not the caller waits. | a worker without a loop; the limits of 5.3 |

## Review Triage Log

Independent review of 2027-01-01. No loss of a message that was accepted, and no second copy.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | `next_due` gives a past time that `claim` never serves, for expired messages and skipped domains: a worker spins | patch, high | It looks as `claim` does, domain by domain. A random test: after nothing is found, the next time is later or there is none |
| 2 | A clock that jumps during an attempt ends a recipient after a mere 450 | patch | `FinishAttempt` has the aged time of the store, which decides |
| 3 | Rows dated by a wrong clock wait for days, or expire untried | patch | See the change log. Both ranges of the due rows are read by the index of the domain; the index by time alone has no use left and is gone |
| 4 | A claim that is given back waits a minute, and each claim copies every hold | patch | `Claim::release`. Holds are looked up, not copied; one let go during a look stays until the next, for the rows read may be older than its results |
| 5 | The kill loop accepts the loss of a message that was answered | patch | One that is gone needs its copies, and the end of each other recipient on the side channel or its expiry. A test loses an open message and sees the loop fail. One end for each recipient, one result for each try |
| 6 | The memory test does not measure the case its constant rests on | patch | As many recipients as there may be, each an Alias of as many accounts with a tag: some 17 MB for two at once, the directory of these accounts included, of 18 MiB reserved. The constant stays |
| 7 | A caller that left never learns that the commit failed | patch | `WhenEnded`, told once in every case |
| 8 | Two comments are not true any more | patch | Corrected |

## Design Notes

**Tables,** all op-logged. Codes are integers of an enum in `queue`; a `detail` or `envelope` begins with its version, so later stories extend them without a new column.

- `outbound_messages`: `position` (key, allocated), `id` (of the body), `origin` and `submitter` (code, id of the identity), `sender` (null: null path), `received_id`, `size`, `tls` (requirement), `submitted_at`, `expires_at`, `closed_at`, `body`, `envelope` (`SMTPUTF8`, `RET`, `ENVID`, `Received` lines). The last two are null once closed.
- `outbound_recipients`, the external ones that wait: `delivery` (key), `message`, `domain` (DNS form), `next_attempt_at`, `tries`, `parameters` (`NOTIFY`, `ORCPT`). The row goes when the recipient ends.
- `outbound_accounts`, the local ones that wait: `delivery`, `account`. Same end.
- `delivery_records`: `id` (key, allocated), `message` (null for one refused at RCPT, story 5.10), `origin`, `submitter`, `recipient` as given, `recipient_key`, `submitted_at`, `status`, `status_at`.
- `delivery_events`: `delivery`, `number` (from 1), `kind`, `at`, `detail` (try, host, command answered, code, enhanced code, cut text, remote queue id, or a cause of our own; next time).

**Later tables:** 5.3 the limit counters; 5.4b the attempts, a journal named by `DeliveryId`, try and number within the try; 5.6b the kept policies; 5.8 the fallback memory; 5.10 the Suppression lists, of `identity`; 8.5 the holds; 5.12 the known recipients, of `identity`; epics 9 and later what forwards and scheduled mail add. The other stories need none here. The token of 5.9 carries the `DeliveryId`: 8 bytes that name message and recipient.

**API of `queue`:**

```rust
submit(&Store, Actor, OutboundMessage<S>, commit) -> Result<(OutboundId, T), QueueError>
Outbound::claim(&self, &Store, now, skip: &BTreeSet<DomainName>) -> Result<Option<Claim>, _>
Outbound::finish(&self, &Store, &Claim, at, Vec<(DeliveryId, AttemptResult)>) -> Result<(), _>
Outbound::expire(&self, &Store, now) -> Result<u64, _>
Outbound::next_due(&self, &Store, now, skip: &BTreeSet<DomainName>) -> Result<Option<i64>, _>
Claim::release(self)
Outbound::count(&self, &Store, now) -> Result<WaitingRecipients, _>
Outbound::queued(&self); Outbound::wait_queued(&self)
read_outbound_body, delivery_record, prune_history(&Store, now, retention)
```

`AttemptResult` is `Delivered`, `Deferred` or `Refused`, each with an `Answer`: a reply of the receiver, or a cause of our own. `finish` takes the results of some recipients of the claim, in one commit; the others stay claimed. `release` gives back what was not tried; its domain stays in `skip` until a connection ends, or the same share comes again. `skip` has the domains at their connection limit; a domain with much due mail hides no other. `queued` wakes the worker.

**API of `delivery`:** `Submissions::submit(&self, &Arc<Store>, SubmittedMail<S>) -> Result<OutboundId, SubmitError>`. `SubmittedMail` has the source (`Source::Identity(SendingIdentityId)`, which gives origin and submitter), the `Envelope`, the TLS requirement, the lifetime in the queue, the time, the text and `when_ended`. `SubmitError::is_temporary` and `may_be_stored` are exhaustive.

**No answer.** After a kill between commit and answer, the client saw no `250` while the message leaves; if it sends again, that is another message, as everywhere in SMTP, and the server does not guess by `Message-ID`. "None twice" is said of one submission. Likewise, a kill between the `250` of a receiver and `finish` sends again.

**Until 5.3,** `Ok` of `submit` stands for `250` in the loops; 5.3 adds the port to the loop of the shipped binary.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `TABELLARIUS_KILLS=100 sh scripts/check.sh kills`, `powerloss`, `startup`, `fuzz` -- expected: exit 0
