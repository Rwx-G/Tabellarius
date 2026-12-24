---
title: 'Story 3.8: Stay in sync with IDLE, CONDSTORE and QRESYNC'
type: 'feature'
created: '2026-12-23'
status: 'ready-for-dev'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-3-context.md'
  - '{project-root}/docs/stories/spec-3-6-browse-mailboxes-and-read-messages-in-thunderbird.md'
  - '{project-root}/docs/stories/spec-3-7-flag-copy-move-and-delete-messages-across-mailboxes.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** A client learns of new mail when it asks, and asks for everything again at each connection.

**Approach:** Each account tells its sessions when something was committed, and they read what changed. IDLE, CONDSTORE and QRESYNC are built on the MODSEQs and the vanished records of story 3.7. Old records are pruned. The acceptance criteria of story 3.8 in `docs/prd/epics.md` apply, except the check with the Gmail app, which waits for the public release (owner, 2026-12-23).

## Boundaries & Constraints

**Always:**
- **Events (AD-11).** An account has one channel, in its registry entry, that carries the latest committed `seq` and nothing else: a subscriber that was slow sees the last value, never a queue. It is published after the commit is durable. The entry lives as long as a subscriber does, and a subscriber keeps neither the writer nor a connection open: an idle account still closes. An op of another family of the account wakes the sessions for nothing at most: they read, find no change, and send nothing.
- **IDLE** (RFC 2177) sends what the view of 3.6 finds changed, `EXPUNGE` included, and ends at `DONE`. Anything else ends the session with `BAD`. Bursts are grouped: one reading at a time for a session, and at most one each `IMAP_IDLE_GROUPING`. Without a Mailbox selected it waits and says nothing. The idle limit of the session is told by `BYE`, never a silent close.
- **What HIGHESTMODSEQ promises.** A client that stores a HIGHESTMODSEQ never asks again for what is below it. So none is sent, in any response, that is above a change the session was not told yet, an `EXPUNGE` held back included (RFC 7162, 3.2.5.1 and 7).
- **CONDSTORE** (RFC 7162): enabled by `ENABLE` or by any command that uses it, once and for the session; from then on each `FETCH` of flags has its MODSEQ. `CHANGEDSINCE`, `UNCHANGEDSINCE` and the `MODSEQ` items work on UIDs and sequence numbers. The condition of `UNCHANGEDSINCE` is judged in the writer's `prepare` step, on the state the op finds: a change committed by another session between the command and its op is `MODIFIED`, not overwritten. `UNCHANGEDSINCE 0` changes nothing that exists.
- **A flag set through one Mailbox** gives a new MODSEQ to each membership of the message, and is told in each Mailbox where a session is.
- **QRESYNC** is enabled by `ENABLE` alone. Then `VANISHED` replaces `EXPUNGE` in every response, `SELECT` takes `QRESYNC (uidvalidity modseq known-uids seq-match)`, and `UID FETCH` takes `VANISHED`. A parameter without `ENABLE QRESYNC` is `BAD`. Another UIDVALIDITY ignores the rest.
- **What left.** From a MODSEQ at or above both `vanished_floor` and `import_modseq`, it is read from the records. From one below either, no record can tell: `VANISHED (EARLIER)` then has every UID below UIDNEXT that has no membership, within `known-uids` if given. That is always true, and spares the client a full resynchronization. Its ranges are computed from the view and written as it goes; never one string in memory for a Mailbox of any size.
- **Never pruned:** the MODSEQ of a membership. So what changed is right from any MODSEQ.
- **Pruning** is an op with its cutoff in the payload, one slice per op, run by the daily maintenance: records older than `CHANGE_RETENTION` leave `vanished` and `changelog`, and `vanished_floor` becomes the highest MODSEQ removed from the Mailbox. It is monotonic, replayed alike, and takes no `highest_modseq` down. `changelog` has a floor of its own, for the state strings of JMAP.
- **Limits** are in `types::limits`. A session in IDLE holds its view and a subscription, no buffer of a long command nor of a reply.

**Never:** SEARCH with MODSEQ (3.9), `NOTIFY` (RFC 5465), push through an external service, a new dependency.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Delivery during IDLE | Mailbox selected | `EXISTS` within a second | N/A |
| 1,000 messages expunged by another session | IDLE with QRESYNC | one `VANISHED`, ranges merged | N/A |
| A message comes and goes between two readings | IDLE | nothing, or `EXISTS` then its removal; never a number that is wrong | N/A |
| Commit between the reading and the wait | IDLE | seen: the subscription is taken before the reading | N/A |
| Account closed as idle, then a delivery | IDLE | told as usual | N/A |
| Account suspended or gone | IDLE | `BYE` | N/A |
| MODSEQ above HIGHESTMODSEQ | QRESYNC or CHANGEDSINCE | nothing changed | N/A |
| MODSEQ 0 | QRESYNC | `BAD`, as its grammar says | N/A |
| Restored server, a MODSEQ from a lost future | QRESYNC | another UIDVALIDITY tells it (epic 6); until then nothing changed | N/A |
| `known-uids` with a huge range | QRESYNC | cost bounded by the messages, not by the range | N/A |
| Stop of the server | sessions in IDLE | `BYE` at once, within the drain | N/A |
| Store cannot answer | IDLE | `BYE [UNAVAILABLE]`, and the client comes back | logged once an hour for each kind |

</frozen-after-approval>

## Code Map

- `crates/store/src/accounts.rs` the registry; `writer.rs` where a commit ends; `mail_reads.rs` `changed`, `vanished`, `ChangePosition`; `mail_change.rs` MODSEQ and `vanished`; `mailbox.rs` the table to extend
- `crates/tabellarius/src/maintenance.rs` the daily work
- `crates/imap` the view of 3.6, STORE of 3.7
- `spikes/s4-memory/rssanon.sh`, `gate-selftest.sh`, to move to `scripts/`

## Tasks & Acceptance

**Execution, pass A (`store`, before 3.6 and 3.7 end):**
- [x] `crates/store` -- the channel of an account, its life beside the idle closing
- [x] `crates/store` -- columns `vanished_floor` and `import_modseq`, floor of `changelog`, the pruning op, the read of absent UIDs by slice; a condition on MODSEQ in the flag op
- [x] `crates/tabellarius` -- pruning in the maintenance; `crates/types` -- limits
- [x] nightly `memory` tier -- the reference load of 50 accounts and 150 sessions against the release binary, with the method of S4 and its self-test; sessions sign in now, IDLE joins in pass B
- [x] tests -- a subscriber never misses the last commit, under a model with closings and reopenings; pruning replayed; a client simulated from random MODSEQs ends in the state of the store, before and after pruning, with and without an import

**Execution, pass B (after 3.6 and 3.7):**
- [ ] `crates/imap` -- IDLE, `ENABLE`, CONDSTORE, QRESYNC, capabilities
- [ ] `crates/imap` -- `* OK [CLOSED]` when a selection replaces another, once CONDSTORE or QRESYNC is enabled (RFC 7162, 3.2.11)
- [ ] tests -- each row of the matrix; several clients that only use QRESYNC end with the state of the store, whatever the order
- [ ] nightly -- imaptest scripts; the `latency` tier has an incremental resynchronization of 50,000 messages, 99th percentile under 50 ms
- [ ] `docs/operations`, `docs/prd/epics.md`, spine AD-6, `CHANGELOG.md`

**Acceptance Criteria:**
- Given 150 sessions in IDLE, when nothing happens for the idle period of an account, then its writer and its connections are closed and the sessions are still told of the next delivery
- Given a client offline for 31 days, when it comes back with QRESYNC, then its copy equals the store and no message body was asked for again

## Implementation Notes

**Pass A (2026-12-23).**

- **The channel is beside the registry, not in it** (`account_events.rs`). The entry of an open account goes when the account closes, and the channel must outlive that: a map of its own in the open store holds one for each account that has a subscriber. A commit is told under the lock of that map, after it is durable, and the last subscriber takes the channel away under the same lock. A subscription holds the map weakly, so one that is forgotten does not keep the data directory locked. It says that something changed and no position: a session knows its own.
- **Tables, not columns.** An older database gets the tables it lacks, never a column (rule of story 3.7), so `vanished_floor` and `import_modseq` are in `mailbox_floors` and the floor of the change log in `changelog_floor`. No row reads as 0.
- **`import_modseq` has no writer yet.** The import of epic 6 sets it. The reads honor it, and the tests write it by hand.
- **`CHANGE_RETENTION`** of the frozen block is `limits::CHANGE_LOG_RETENTION`, which existed.
- **Payloads.** `PruneChanges` is the new variant 12 of the mailbox family. No payload of story 3.7 changed: the condition of `ChangeFlags` and the messages it left are never logged, since a replay applies the outcome.
- **The floor is judged in the snapshot of each page** (`Store::departed`): a prune between two pages would otherwise pass for the end. `Store::vanished` stays for a view that is read all along, and says so.
- **A record below the floor that is not old**, after a clock that went back, stays until it is old. It harms nothing: below the floor the records are not read.
- **Absent UIDs** end below UIDNEXT as the store has it at each slice. Pass B must end the range below the UIDNEXT it announced.
- **`UNCHANGEDSINCE` over several ops of one command**: each op judges on what the ones before left, so pass B gives a message to one op only.
- **The daily pass** takes one account at each round of the maintenance, closed ones included, and begins again when the server starts. It is kept in memory: a pass that finds nothing old writes nothing.
- **A failed account** has a second turn at the end of the pass, the last to fail first, and then waits for the next one.
- **A deleted Mailbox** is `Departed::Gone`, and `None` from `Store::absent_uids`. `Store::changed` and `Store::vanished` give an empty page for one, so pass B looks for the Mailbox before it reads them.
- **Budget.** The event channel was counted as 64 slots and has one: 400 KB of the memory budget are free again.
- **The allocator kept the memory of password hashes**, which the new tier found: after the 150 sign-ins the idle server held 82 to 1,547 MiB, by chance, against a ceiling of 244. Story 3.4 cured the cause: `auth` uses the memory of its hashes again. Thresholds for glibc, tried here first, gave the same result at about 3% of the deliveries a second, and were taken out.
- **Memory tier.** 67 MiB at most and 0.16% of one core on a development machine, with every listener bound, the 50 accounts open after a delivery and 150 sessions signed in over TLS. About 19 MiB of it is the memory kept for the next password hash. No Mailbox is selected and nobody is in IDLE yet, and what clients read is not part of it before 3.6: pass B adds them to the same test.

## Spec Change Log

## Review Triage Log

Pass A, read on 2026-12-24.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | No test held that the daily prune goes through the accounts of the Directory | patch | A test with a real Directory and one with the shipped binary |
| 2 | A deleted Mailbox looked like one nothing left | patch | `Departed::Gone`, and no answer from `absent_uids` |
| 3 | The floor of the change log could be lowered without a test failing | patch | Asserted |
| 4 | An account whose prune fails waited a day | patch | One more turn at the end of the pass |
| 5 | The allocator settings that cured the memory of the hashes cost deliveries | patch | Removed: story 3.4 took the cause away, and the memory is the same without them |
| 6 | Figures and a comment out of place | patch | Corrected |

## Design Notes

**One answer below the floor.** The epic asks for a full resynchronization below `vanished_floor` and for the absent UIDs below `import_modseq`. RFC 7162 (3.2.6) lets a server name any UID that does not exist, so the absent UIDs are right in both cases, and cheaper for the client. AD-6 and the epic are corrected in pass B.

**A value, not a queue.** The sessions read the store by MODSEQ, so an event only has to wake them. A channel that keeps the last value cannot lag, which removes the case AD-11 describes.

## Verification

**Commands:**
- `sh scripts/check.sh pr`, `audit`, `kills`, `fuzz`, `memory` -- expected: exit 0
- `sh tests/e2e/run.sh smoke`, `mail` -- expected: exit 0
