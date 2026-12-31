---
title: 'Story 5.2: Queue outbound mail durably through delivery::submit'
type: 'feature'
created: '2026-12-31'
status: 'ready-for-dev'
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
- [ ] `crates/types` -- `DeliveryId`, limits, schedule, lifecycle event
- [ ] `crates/queue` -- tables, ops, API; `SetInboundOutcome` ends the local recipients of its message
- [ ] `crates/delivery` -- `Submissions`, wired to the fan-out of `Reception`
- [ ] `crates/tabellarius` -- wiring, drain, expiry and pruning in the maintenance, setting
- [ ] tests -- each row of the matrix; query plans; replay with mixed ops; fixtures; fuzz seeds
- [ ] `crates/delivery/tests/submission_durability.rs`, `scripts/check.sh` -- the loop below, in `kills` and `powerloss`
- [ ] `docs/testing.md`, `docs/security/threat-model.md`, `CHANGELOG.md`, spine AD-4, AD-8, AD-13

**Acceptance Criteria:**
- Given mixed submissions (external, local, both), attempts and prunes, some on a full disk, when the process is killed or the power cut, then every submission that returned `Ok` is there once, with all its recipients and its bytes; any other is there once and whole, or not at all; no account has a copy twice; no result that was answered is lost; every message without a waiting recipient is closed; the collection leaves the bodies of open messages and no other
- Given one kill placed between the commit and the answer, and one between two local copies, when the server starts again, then the first message is there once and the second reaches every account once
- Given a store of the version before with open inbound records, when it opens, then they are delivered and mail can be submitted
- Given 100,000 closed messages, when the server starts or claims, then neither takes longer than with none

## Implementation Notes

## Spec Change Log

## Review Triage Log

## Design Notes

**Tables,** all op-logged. Codes are integers of an enum in `queue`; a `detail` or `envelope` begins with its version, so later stories extend them without a new column.

- `outbound_messages`: `position` (key, allocated), `id` (of the body), `origin` and `submitter` (code, id of the identity), `sender` (null: null path), `received_id`, `size`, `tls` (requirement), `submitted_at`, `expires_at`, `closed_at`, `body`, `envelope` (`SMTPUTF8`, `RET`, `ENVID`, `Received` lines). The last two are null once closed.
- `outbound_recipients`, the external ones that wait: `delivery` (key), `message`, `domain` (DNS form), `next_attempt_at`, `tries`, `parameters` (`NOTIFY`, `ORCPT`). The row goes when the recipient ends.
- `outbound_accounts`, the local ones that wait: `delivery`, `account`. Same end.
- `delivery_records`: `id` (key, allocated), `message` (null for one refused at RCPT, story 5.10), `origin`, `submitter`, `recipient` as given, `recipient_key`, `submitted_at`, `status`, `status_at`.
- `delivery_events`: `delivery`, `number` (from 1), `kind`, `at`, `detail` (host, reply, enhanced code, cut text, remote queue id, next time).

**Later tables:** 5.3 the limit counters; 5.4 the attempts, a journal named by `DeliveryId` and try; 5.6b the kept policies; 5.8 the fallback memory; 5.10 the Suppression lists, of `identity`; 8.5 the holds; epics 9 and later what forwards and scheduled mail add. The other stories need none here. The token of 5.9 carries the `DeliveryId`: 8 bytes that name message and recipient.

**API of `queue`:**

```rust
submit(&Store, Actor, OutboundMessage<S>, commit) -> Result<(OutboundId, T), QueueError>
Outbound::claim(&self, &Store, now, skip: &BTreeSet<DomainName>) -> Result<Option<Claim>, _>
Outbound::finish(&self, &Store, &Claim, at, Vec<(DeliveryId, AttemptResult)>) -> Result<(), _>
Outbound::expire(&self, &Store, now) -> Result<u64, _>
Outbound::next_due(&self, &Store) -> Result<Option<i64>, _>; Outbound::queued(&self)
read_outbound_body, delivery_record, prune_history(&Store, now, retention)
```

`AttemptResult` is `Delivered`, `Deferred` or `Refused`, each with an `Answer`; `finish` takes one for every recipient of the claim. `skip` has the domains at their connection limit; a domain with much due mail hides no other. `queued` wakes the worker.

**API of `delivery`:** `Submissions::submit(&self, &Arc<Store>, SubmittedMail<S>) -> Result<OutboundId, SubmitError>`. `SubmittedMail` has the source (`Source::Identity(SendingIdentityId)`, which gives origin and submitter), the `Envelope`, the TLS requirement, the lifetime in the queue, the time, the text and `may_be_stored`. `SubmitError::is_temporary` is exhaustive.

**No answer.** After a kill between commit and answer, the client saw no `250` while the message leaves; if it sends again, that is another message, as everywhere in SMTP, and the server does not guess by `Message-ID`. "None twice" is said of one submission. Likewise, a kill between the `250` of a receiver and `finish` sends again.

**Until 5.3,** `Ok` of `submit` stands for `250` in the loops; 5.3 adds the port to the loop of the shipped binary.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `TABELLARIUS_KILLS=100 sh scripts/check.sh kills`, `powerloss`, `startup`, `fuzz` -- expected: exit 0
