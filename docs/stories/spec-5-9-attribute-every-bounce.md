---
title: 'Story 5.9b: Attribute every bounce to its message and recipient'
type: 'feature'
created: '2026-12-31'
status: 'ready-for-dev'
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
- [ ] `crates/store`, `crates/identity` -- ring: ops, table, derivation for each live DEK generation, sign and verify; check of the domain length
- [ ] `crates/queue` -- the event and its op, whose `prepare` checks the status
- [ ] `crates/smtp` -- return path and `DSN` parameters in the worker; the path of RCPT and of the message
- [ ] `crates/admin`, `crates/tabellarius` -- `admin bounce-key show|rotate`, wiring, metric, maintenance
- [ ] tests -- each row of the matrix; every outcome iterated; window on a `ManualClock`; rotation and retirement of the DEK; replay, fixtures, fuzz seeds, session target with tokens
- [ ] `tests/e2e` -- the peer accepts, then bounces: the record says so; then forged tokens: wrong MAC, unknown version, unknown message, another recipient
- [ ] `docs/operations/interim-host.md`, `docs/security/threat-model.md`, `docs/testing.md`, `CHANGELOG.md`, spine AD-4 and AD-13

**Acceptance Criteria:**
- Given each forged bounce, when it is sent, then the logical dump of `queue.db` is the same before and after, and its own count grew by one
- Given a token of the day before a rotation, when its report comes within 7 days, then it is attributed, and refused after
- Given a flood of forged tokens, when it runs, then no read of `queue.db` is made for it

## Implementation Notes

## Spec Change Log

## Review Triage Log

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
