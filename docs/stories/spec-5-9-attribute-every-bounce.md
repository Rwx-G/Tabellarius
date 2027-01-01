---
title: 'Story 5.9b: Attribute every bounce to its message and recipient'
type: 'feature'
created: '2026-12-31'
status: done
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-5-9a-read-bounce-tokens-and-reports.md'
  - '{project-root}/docs/stories/spec-5-2-queue-outbound-mail-durably.md'
  - '{project-root}/docs/stories/spec-5-4b-deliver-queued-mail-to-remote-servers.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** A server that accepts a message and gives it up later says so by mail. Today that report reaches nobody, and a forged one could not be told from it.

**Approach:** Each recipient of identity mail gets a return path of its own, with the token of story 5.9a. Port 25 takes mail to such an address, reads the report and writes `bounced_async` in the Delivery record. The criteria of story 5.9 in `docs/prd/epics.md` all apply; the decisions below complete them.

## Boundaries & Constraints

**Always:**
- **Return path.** `b+<token>@` the domain of `From` itself, a Hosted domain by story 5.1, so SPF aligns in strict mode too. The worker makes it at each attempt, one transaction for each recipient, committed before the next. `create` and `change` of an identity refuse a sender domain above 195 characters, which leaves room for the longer address of 5.12 too.
- **What is asked of the receiver,** when it offers `DSN`: `NOTIFY=FAILURE`, `RET=HDRS` and `ORCPT` with the recipient, whatever the application asked.
- **Key ring,** of `identity`, op-logged in `global.db`: version, generation of the server DEK, time it stopped signing. No key is stored: each is derived (AD-9). The first is made at the start; `admin bounce-key rotate`, audited, makes the next, and so does the maintenance after a rotation of the server DEK.
- **Window.** A version is accepted while it signs, and 7 days after. Since each attempt makes its token anew, those days only have to cover the queue of the receiver, not ours nor the 30 days of history. Then its row is pruned, which frees the DEK generation.
- **At RCPT,** after the marks of the Shadow mode and before the directory: a Hosted domain and a local part with the structure of a token. Then, in this order: MAC, record, identity. Refused as an unknown recipient is, and counted: a wrong MAC, a version unknown or past its window, no such record, a deleted identity. A suspended one still gets its bounces. Only a verified token costs a read, off the runtime.
- **Any sender** is taken at RCPT, for servers that verify a return path call with one. The blocklists, the greylist and the spam filter are not asked: the MAC says more. The address is alone in its transaction: another recipient beside it gets `452`.
- **After the message:** the first 256 KiB are read in memory, the rest is counted and dropped, nothing is stored. `250` follows the commit. Whatever could not be read or used gets `250` too, and is counted: nobody is ever answered.
- **What counts.** A failure whose original recipient, as written or decoded (5.9a gives both, since nothing tells which a server wrote), or final one has the `AddressKey` of the record. The format of a table row (5.9a) needs the null sender as well; a standard report does not.
- **State.** Only a `delivered` record becomes `bounced_async`, once. One that failed already stays as it is. One that still waits gets `451` after the message, never at RCPT: the receiver comes again once the attempt is recorded.
- **What is kept:** codes, reporting and remote host, the answer within the limits of 5.9a, whether the final recipient is the one written to. When it is not, the text of the answer is left out too, since servers repeat the address in it: the codes and the hosts stay. Not that other address, nor anything of the returned message. It lives as long as the record.
- **Counts:** one metric with an outcome for each case, without identity, domain or address. Logs have the `DeliveryId`.

**Never:**
- A suppression, a class of refusal, an alert (5.10); an unsubscribe address (5.12); SRS.
- A report, a reply or a delay notice sent by us for this mail, or a copy of it in a Mailbox.
- The token path on submission, or for a copy of the Shadow mode.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Bounce | valid token, `failed`, same recipient | `bounced_async` with the answer | N/A |
| Refused at once | `550` during delivery | `bounced_sync` on the same record | N/A |
| Address of an account `b` | `b+news@` | resolved as before | N/A |
| Forged | wrong MAC; old version; pruned record | `550`, nothing read | counted by cause |
| Replayed | token of one recipient, report on another | record unchanged, `250` | counted |
| Twice | the same report again | one event | counted |
| Several recipients | the report names ours among others | ours alone | N/A |
| Forwarded | original recipient ours, final another | `bounced_async`, says "another address", with codes and no text | N/A |
| Delayed, relayed | valid token | unchanged, `250` | counted |
| Out of office | valid token | unchanged, `250`, no reply | counted |
| Early | the report comes before our commit | `451`, then attributed | N/A |
| Callback | `RCPT` during our own delivery, then `QUIT` | `250` at RCPT | N/A |
| Store down | commit fails | `451` | N/A |

</frozen-after-approval>

## Code Map

- `crates/smtp/src/session.rs` `rcpt`, `rcpt_of_a_copy` (alone in its transaction), `Turn::WaitForLists` (a turn that waits), `deliver`; `server.rs` `Site`, `Deliver`, `Event`; `incoming.rs`; the release function of 5.4b
- `crates/identity` ops and snapshot of 5.1; `crates/store/src/keyed.rs`, `rotation.rs`; `KeyedHashColumns` in `crates/auth/src/ops.rs`
- `crates/queue` `delivery_record`, event kinds of 5.2
- `crates/tabellarius/src/`: `inbound/`, `metrics.rs`, `maintenance.rs`, `replay_tests.rs`; `crates/admin/src/`
- `tests/e2e/runner/smoke.sh`, `peer-mta`

## Tasks & Acceptance

**Execution:**
- [x] `crates/store`, `crates/identity` -- ring: ops, table, derivation for each live DEK generation, sign and verify; check of the domain length
- [x] `crates/queue` -- the event and its op, whose `prepare` checks the status
- [x] `crates/smtp` -- return path and `DSN` parameters in the worker; the path of RCPT and of the message
- [x] `crates/admin`, `crates/tabellarius` -- `admin bounce-key show|rotate`, wiring, metric, maintenance
- [x] tests -- each row of the matrix; every outcome iterated; window on a `ManualClock`; rotation and retirement of the DEK; replay, fixtures, fuzz seeds, session target with tokens
- [x] `tests/e2e` -- the peer accepts, then bounces: the record says so; then forged tokens: wrong MAC, unknown version, unknown message, another recipient
- [x] `docs/operations/interim-host.md`, `docs/security/threat-model.md`, `docs/testing.md`, `CHANGELOG.md`, spine AD-4 and AD-13

**Acceptance Criteria:**
- Given each forged bounce, when it is sent, then the logical dump of `queue.db` is the same before and after, and its own count grew by one
- Given a token of the day before a rotation, when its report comes within 7 days, then it is attributed, and refused after
- Given a flood of forged tokens, when it runs, then no read of `queue.db` is made for it

## Implementation Notes

**Choices**

- The ring is `identity::BounceKeys`, a snapshot in memory beside its table. A token is checked against it without a read and without blocking, so a flood of forged ones costs a MAC each. At most `BOUNCE_KEYS_MAX` versions are in the ring: past it a rotation is refused until one leaves the window.
- A claim is released once for each attempt, not for each recipient: its recipients are grouped by return path, and each group has a transaction of its own over the one connection. The text is the same for all of them, and so are its signatures, since a return path is in the envelope alone. 5.12 puts a header of each recipient above the text: each copy is then signed for itself, without the text being read again (`Signer::read` once, `Signer::finish` for each). That is the seam.
- The domain of the return path is read from the `From` of the text that leaves, in the one reading the signatures need (`ReadText::author`), since the envelope sender may be of another domain. Submission lets no message in without one; one in the queue that has none is a fault of ours: it is put off with an error in the log (`ReleaseError::NoAuthor`).
- An attempt keeps of each return path its token, and the domain once for all, and derives `ORCPT` from the address: both written out for a hundred recipients took more than what an attempt has reserved (`OUTBOUND_TRANSACTION_BYTES`).
- Recipients that had no turn because the connection ended come back at once, and no try is counted for them. That needs a recipient with a final result in the same attempt: without one they are put off like the others, so a server that always closes cannot make the worker turn in circles. No other server of the domain is tried for them in that attempt: the one that took the others works, and what a backup says could end them. Those put off without having been named to a server have the cause `OwnCause::NoTurn`, unless another server was left for its policy or its records: what it was left for says more.
- The message of a bounce takes its turn and its memory from those of the deliveries (`Reading::turn`), so there is no budget of its own. Past `DELIVERY_REPORT_SOURCE_MAX_BYTES` the rest is counted and dropped. While it is received it takes memory of the spool as it comes, and never a file (`Spool::receive_without_a_file`): without room it is put off at its end. Each message that is refused before it is whole is counted (`BounceOutcome::NotReceived`).
- `BounceOutcome` has the cases, and the metric and the tests go through its `ALL`.
- A store that takes no first key, as on a full disk, does not fail the start. Mail comes in, messages of Sending identities wait without a try, and the maintenance of the keys makes the key once it can. A key ring that cannot be read fails the start, as the other rings do.
- Keys are deleted by the time of the store (`Store::prune_time_unix_ms`), a new one is dated by the clock.
- A record that failed already, or that has its bounce, is told by the `prepare` of the op, so two sessions with the same report make one event.

**For later stories**

- 5.10 finds the codes and the answer in the `BounceReport` of the event, and the place where a bounce is attributed in `smtp::Bounces`.
- 5.12 has room for its longer address under `SENDING_DOMAIN_MAX_LEN`.

**Limits**

- SRS and the bounces of accounts are not part of it.
- A report that names only an address the message was passed on to, without `ORCPT`, is counted and not attributed.
- While the clock is ahead, a token of a replaced key is refused once its window is over by that clock. The key stays, so its bounces are taken again when the clock is right.
- A data directory put back to an earlier state draws the same `DeliveryId`s again, and a token is the same for the same id and key. A late bounce of a message sent after that state, and lost with it, then has the token of a newer message. It is attributed only when it names the recipient of that one, so no other address is ever blamed, but for the same address the failure may be put down to the wrong message. A rotation after the restore ends that with the window of the key, unless the lost state had rotated as well: the key of that version and generation is the same one. Story 12.6 has the restore: it has to move the sequence of the ids past what the lost state can have drawn.

## Spec Change Log

- `#[ignore]`d tests that name a tier of `tests/e2e/run.sh` are checked to be among those it runs (`workspace_policy`): the end-to-end bounce was first left out by the filter of its tier.
- The end-to-end bounce is in the `mail` harness (`tests/e2e/run.sh mail`), not in `smoke`: that one has the Postfix that takes mail, and the addresses mail may leave for. `peer-mta` gives the mail of one recipient to a program that fails.

## Review Triage Log

2027-01-01, one independent review. All are fixed, each with a test. Q is what it left open.

| # | Finding | What is done |
|---|---|---|
| 1 | Keys were deleted by the raw clock: one that is ahead deleted a key still needed | By the earlier of the clock and the time of the store |
| 2 | Recipients without a turn were offered to the next server, though the preferred one works | The attempt leaves the route, and they come back to the same server. One whose next connection was gone is no longer taken for waiting |
| 3 | A bounce reserved its whole share of the memory at `DATA`, and a refusal was not counted | Memory is taken as the message comes; `not_received` counts each message refused before it was whole |
| 4 | Recipients never named to a server were said to have lost the connection | `OwnCause::NoTurn` |
| 5 | A test claimed that every outcome is tested | One test makes each happen, and compares with `BounceOutcome::ALL` |
| 6 | A doc comment stood on the wrong function | Each has its own |
| Qa | A first key that could not be stored failed the start | See the choices; the server starts, and has the key later |
| Qb | Ids drawn again after a restore | See the limits; nothing is added before 12.6 |

## Design Notes

- **Needs of 5.2 and 5.4b:** `DeliveryId` never drawn again; `delivery_record` by id in one indexed read, with status, `recipient_key` and submitter; the release function of 5.4b runs at each attempt, and gives one message for each recipient of a claim from this story on, before the signature of 5.5b. A connection carries them one after the other.
- **Who knows a token** is the receiver and whoever gets the full source of the message. They can report a failure of that one recipient, once. That is accepted, and written in the threat model with the order of the ids.
- **Forwarded without `ORCPT`:** the report names only an address we never wrote to, as a replayed token does. It is counted, not attributed.
- **Before the Cutover** the MX of a domain is another server, which refuses these addresses: such bounces are lost. `interim-host.md` says so.
- **Local recipients** of an identity never pass through the worker and have no token.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh kills`, `fuzz` -- expected: exit 0
- `sh tests/e2e/run.sh smoke` -- expected: exit 0
