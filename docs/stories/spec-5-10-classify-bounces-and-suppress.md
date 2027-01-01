---
title: 'Story 5.10: Classify bounces and keep a Suppression list for each identity'
type: 'feature'
created: '2026-12-31'
status: 'done'
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-5-1-manage-sending-identities.md'
  - '{project-root}/docs/stories/spec-5-2-queue-outbound-mail-durably.md'
  - '{project-root}/docs/stories/spec-5-4b-deliver-queued-mail-to-remote-servers.md'
  - '{project-root}/docs/stories/spec-5-9-attribute-every-bounce.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** An application that keeps writing to dead addresses ruins the reputation of the server, and one that drops an address after a policy refusal loses a good recipient.

**Approach:** One table of codes gives each permanent failure a class. An invalid address goes on the Suppression list of the identity, a policy refusal alerts, anything else only fails. The criteria of story 5.10 in `docs/prd/epics.md` all apply; the decisions below complete them.

## Boundaries & Constraints

**Always:**
- **Table of classes,** a constant of `queue`, which owns the answers; `identity` owns the lists and gets a cause, never a code to judge. Each row has its class and source: the IANA registry of enhanced status codes, RFC 3463, RFC 7504, RFC 7505.
  - *Invalid address:* 5.1.1, 5.1.3, 5.1.6, 5.1.10, 5.2.1; the basic code 556 without an enhanced one.
  - *Policy:* all of 5.7; 5.1.7 and 5.1.8, which are about the sender; any 5xx without an enhanced code before `RCPT`.
  - *Other:* all the rest, 5.1.2, 5.2.2, 5.4 and a bare 550 included.
- **Which code counts.** The basic code says whether a reply is permanent: `450 5.1.1` is not, and only fails if the message expires on it. An expiry never suppresses; it is a policy failure when its last answer was, 4.7 included. An enhanced code counts when its class agrees with it, and then wins over the basic one. In a report, `Status` counts, unless it is only `x.0.0` and an `smtp` diagnostic has a better one.
- **Table of known answers,** a second constant of `queue`, which 5.11 completes: receiver (suffixes of host names, matched on whole labels), code, words the text must hold, cause, URL of the source, day it was read. This story brings the table, its matching and the rows whose cause is a rate: Gmail says 5.2.1 of a disabled account and of one that gets mail too fast. An answer with such a row is *other*. The host is the one the attempt spoke to; for a report, the one it names.
- **Text can only prevent** a suppression, never cause one, nor an alert.
- **Invalid only if ours.** It suppresses when the answer is to `RCPT`, or to a message that went to one recipient in its transaction (to several, it does not say which address is dead), or comes from a report whose final recipient is the one written to. Exim names the address it was given there, even when the dead one is where that forwards: this cannot be told apart, and suppresses. A null MX found by our own lookup is 5.1.10.
- **Entry:** identity, `AddressKey`, recipient as given, cause, `DeliveryId`, codes, answer (cut as in 5.9a), time. A tag counts: `a+x@` and `a@` are two. The first entry stays: a second bounce changes neither its answer nor its expiry. It is written in the commit that ends the recipient or records the bounce.
- **Period** of an entry made by a bounce. An audited setting, 1 to 730 days, 180 by default, for all identities. Expiry is the time of the entry plus the setting in force, so a change moves every expiry. Past it an entry counts for nothing, pruned or not; the prune is an op with an absolute cutoff.
- **Submission.** Looked up at RCPT after the check of the sender and before the limits, by an indexed read: `550 5.7.1`, with the cause and the date of the expiry. It counts in no limit, nor among the refusals that close a session. The others proceed.
- **Its record.** What was refused is written once, when the transaction ends: with the message if one was accepted, else in a record without message. Without message, one record an hour for each identity and recipient; the metric counts all. Such a record is pruned as the others, from its own time.
- **Mail already queued** is looked at again before each attempt: a suppressed recipient ends as `suppressed`, without a connection.
- **Policy alert,** one for each identity, open while one of its messages failed for policy in the last 24 hours. A check every 5 minutes raises, updates and clears it from the Delivery history, so a restart changes nothing. It gives the number, three domains at most and the last code: no address, no text of the receiver.
- **Deletion of an identity** starts an intent in its batch, whose follow-up in `queue.db` removes the list. Changing nothing when done again, it does not expire. An entry is added under the turn deletions take, so none appears after.
- **Administrator.** `admin sending-identity suppression list <identity>`, in pages, with a part of an address to search; `suppression remove <identity> <recipient>`. A removal is recorded in the audit log before it takes effect, by identity and the `DeliveryId` that made the entry, never the address.

**Never:**
- An entry added by hand, imported or shared between identities; suppression for Users.
- A suspension of an identity for its bounces (epic 8); causes other than a rate, and sentences (5.11); the cause "unsubscribed", which never expires (5.12).
- An alert for each message or domain; the list held whole in memory.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Dead address | `550 5.1.1` at RCPT, or in a report | failed, suppressed | N/A |
| Rate | Gmail, `550 5.2.1` with the words of a rate | failed | N/A |
| Not a rate | the same words from another host; Gmail, 5.2.1 with other words | failed, suppressed | N/A |
| Policy | `550 5.7.26` after the message | failed, alert | N/A |
| Unclear | `550` without a code; 5.2.2; 5.1.2 | failed | N/A |
| Disagreement | `450 5.1.1`; `550 4.2.1` | retried; failed, class other | N/A |
| Forwarded | 5.1.1 about another final recipient | failed, not suppressed | N/A |
| Generic report | `Status: 5.0.0`, diagnostic `550 5.1.1` | suppressed | N/A |
| Submission | one suppressed of three, in another case | `550` for it, two leave, `suppressed` recorded | N/A |
| All suppressed | then `DATA` | refused, records without message | N/A |
| Fifty suppressed | in one transaction | the session stays open | N/A |
| Removed | then submitted again | accepted | a new bounce adds it again |
| Not listed | `remove` | nothing changes | says so |
| Period shortened | 180 to 30 days | older entries count no more | N/A |
| Identity deleted | then its name is created again | empty list | N/A |

</frozen-after-approval>

## Code Map

- `crates/identity` ops, turn and snapshot of 5.1; `crates/queue` `Outbound::finish`, `AttemptResult`, `delivery_records` of 5.2, bounce op of 5.9
- `crates/smtp` submission session of 5.3, worker of 5.4; `session.rs` `refuse_recipient`, `RefusedForAList` (told once, when the transaction ends)
- `crates/types/src/`: `intent.rs` `RANGES`, `alert.rs`, `address_key.rs`, `limits.rs` `SUPPRESSION_LIST_RETENTION`, `lifecycle.rs`
- `crates/store` `IntentHandler`; `crates/directory` the flow of a new account, as the model; `crates/audit` `record`, for what is no op of `global.db`
- `crates/admin/src/page.rs`; `crates/tabellarius/src/maintenance.rs`, `settings.rs`, `registry.rs`, `replay_tests.rs`

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- range and kind of the intent, alert and key, limits, lifecycle event
- [x] `crates/identity` -- Suppression lists: ops, table with its cause, lookup, prune; intent
- [x] `crates/queue` -- both tables and the classification, a pure function; event and result `suppressed`, records without message and their prune; ops of `identity` in the commits of `finish` and of a bounce
- [x] `crates/smtp` -- submission, worker, bounce path
- [x] `crates/admin`, `crates/tabellarius` -- routes, commands, setting, check of the alert, wiring
- [x] `docs/operations/bounces.md` -- what each class does, with the table of classes; a test compares it with the constant
- [x] tests -- each row of the matrix; every row of both tables iterated, at each stage; kill between the deletion and its follow-up; replay, fixtures, fuzz seeds; e2e `mail`: a dead address, then its refusal
- [x] `docs/security/threat-model.md`, `CHANGELOG.md`, spine AD-4 and AD-27

**Acceptance Criteria:**
- Given each code of the IANA registry kept as a fixture, when it is classified, then it suppresses only if a row says so
- Given any host and any text, when they are added to an answer, then none that did not suppress does
- Given a kill at any point around a failure, when the server starts again, then the recipient is failed and suppressed, or neither
- Given 100,000 entries, when a recipient is submitted, then the lookup uses the index

## Implementation Notes

Part one, which needs neither 5.3, 5.4b nor 5.9b: the tables and the classification, the lists with their intent, the setting, the prune, the administrator's routes and commands. Part two connects them: the event and result `suppressed`, records without a message, the entry in the commit of `finish`, the checks at `RCPT` and before an attempt, the alert about policy with its key, the e2e test in `mail`, and what the threat model says of these. Part three came on top of story 5.9b: the entry in the commit that records a bounce.

- **Classification.** `queue::FAILURE_CLASSES` and `queue::KNOWN_ANSWERS` are the two constants. `Judgment::of_refusal`, `of_expiry` and `of_report` are pure, and `of_refusal` is told whether the recipient was alone in its transaction; `FailureClass::suppresses` gives the cause.
- **Words of a known answer.** The text of a reply of several lines repeats the enhanced code at the start of each, so a row has words looked for one by one, never a phrase. The row of Gmail is `receiving` and `rate`.
- **The door for part two.** `Identities::submit_failures` takes the batch of `queue.db` that records the failures, adds their entries and commits it, while it holds the turn of the changes shared: others commit theirs meanwhile, and no identity goes. `Identities::suppression` is the lookup.
- **The flow of a deletion** is one that `identity` runs itself (`OwnedFlow`), since an intent has one follow-up, in one commit. The deletion runs it, and the maintenance round runs what is left, first right after the start.
- **A domain without mail.** `OwnCause::NoMx` is a null MX alone, and `DomainAbsent`, which does not suppress, the rest: the names, codes and words of story 5.4b.
- **The time of an entry** is `Store::prune_time_unix_ms`. One of the future is dated again only when it is past the later of the clock and the recorded time, so that a host that starts in 1970 loses no list.
- **An entry that expired and is not pruned** gives its place to the next failure: the op has the moment before which an entry no longer counts, so replay gives the same.
- **Ops of `queue` are numbered 9 to 11**, and the status `suppressed` is 9, since story 5.9b takes the 8 of both: `RecordSuppressed` with or without a message, `EndSuppressed` before an attempt, `PruneSuppressed` for the records without a message. The detail of such an event is the entry alone, at version 3: version 1 is that of an attempt, and 2 that of a report.
- **`Outbound` has the lists** (`with_suppressions`): one place asks for them at `RCPT`, before an attempt, and when a result is committed. `finish` classifies by itself, so its callers say nothing of it. Its results are those of one transaction: a recipient was alone when no other of them was refused with an answer to the message. Since story 5.9b each recipient has a transaction of its own, for its return path, so that is always so for what the worker sends.
- **A report** goes through the same table. `Outbound::record_bounce` classifies what is kept of it (`BounceReport`), so that the policy alert, which reads the history later, says the same. The entry is in the batch of `RecordBounce`, whose check refuses a second report whole: an entry an Administrator removed does not come back with it. What is no failure, or is about another recipient, never comes that far.
- **One record an hour**, with a message or without, is decided in `prepare` of the op, so two transactions that end at once make one. A look before it saves the commit.
- **At most 100 suppressed recipients of a transaction** are kept, for the memory of the session, each address once, as those that are taken. So a full session holds no more than before, and its reserve stays at 288 KiB. One more is told `452`, so none goes without its record.
- **A list that cannot be read** refuses nobody for good and sends nothing: `451` at `RCPT`, and the message waits in the queue.
- **Ops of `identity` are numbered 13 to 16**, since story 5.5a takes those before. None is declared to grow: an entry goes in the commit that ends a recipient, which the reserve of free disk space lets pass.
- **Reading a list is in the audit log too**, before anything is shown, as the reading of the rejection log is (AD-18). The entry does not say for what was searched.
- **The setting** is `outbound.suppression_retention`, `90d` for instance: `config` reads and shows days now, for every duration.

## Spec Change Log

| Date | Change | Why |
|------|--------|-----|
| 2027-01-01 | **Invalid only if ours** (frozen, approved): an answer to the message suppresses only when the transaction had one recipient | to several, it does not say which address is dead, and live ones would be suppressed |
| 2027-01-01 | **Submission** (frozen, approved): at `RCPT` the list is looked up for recipients at other servers alone | an entry made while another server had the domain would refuse an account of this one for 180 days |
| 2027-01-01 | **Its record** (frozen, approved): one record an hour for each identity and recipient, with a message too | an application that names a dead address with each message would write a record for each |
| 2027-01-01 | **Which code counts** (frozen; decided by the coordinator of the epic): a `Status` of an invalid address counts only when the SMTP answer the report repeats, if there is one, says the same by itself; else that answer counts | Sendmail makes up 5.1.1 from a bare 550, 5.1.6 from 551 and 5.1.3 from 553. It only ever prevents a suppression |

## Review Triage Log

Independent review of part one, 2027-01-01.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | A report that names no host matches no known answer, so a live mailbox over its rate is suppressed | patch, high | Without a host, the code and the words are enough; another named host still does not match. The test that asserted the defect asserts the contrary |
| 2 | `DeleteSuppressionList` is unbounded and holds the writer of `queue.db`, at a start too | patch | The op takes `most`. The flow is an `OwnedFlow` in bounded commits, run by the deletion and by the maintenance. What is left counts for nothing. The first commit comes without a look, for a failure that still waits for the writer |
| 3 | An empty page with a `next` shows an address and is not in the audit log | patch | Every page is |
| 4 | The period goes by the clock alone, and an entry of the future lasts too long | patch | `SuppressionPeriod::now` takes the time the store deletes by. An entry of the future counts as made now, and the prune dates it, unless the clock may be the one that is wrong |
| 5 | `--after '-a@...'` is taken for an option | patch | `--after='...'` is printed |
| 6 | `NoMx` is also a domain that does not exist, which must not suppress | patch | `DomainAbsent` is apart, as in 5.4b, and does not suppress |
| 7 | A test about the time of the flow shows nothing of a second run | patch | The op is applied twice, and the rows of two identities compared |
| 8 | Failures commit one by one, behind every change of an administrator, and the turn can be dropped before the commit | patch | The turn is an `RwLock`, and `submit_failures` holds it shared until the commit ended: no caller has it in hand |
| 9 | An answer to a message for several recipients suppresses them all | patch, high | `of_refusal` is told whether the recipient was alone |
| 10 | The setting is in hours | patch | `config` takes `d` |
| 11 | The prune and the removal of a list go on for ever when a commit changes nothing, and the maintenance with them (seen in a mutation check) | patch | After a round that left the same first entry they end with an error (`tabellarius_store::Rounds`, as the older loops that clear rows), which the maintenance reports |

Independent review of part two, 2027-01-01. It found no wrong suppression.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 12 | An address of a domain that is hosted here since stays refused for as long as its entry lasts | patch, medium | The list is looked up for recipients at other servers alone |
| 13 | Nothing bounds the records written with a message | patch, medium | The hourly rule holds for both |
| 14 | The number in the policy alert has it written again at each check | patch | An open alert is worded again once an hour, and once more in that hour for another code |
| 15 | The policy alerts are not among those `ALERTS_OPEN_MAX` has room for | patch | It is raised, and the assertion has `SENDING_IDENTITIES_MAX` |
| 16 | Results given again after an unknown commit put back an entry an Administrator removed meanwhile | patch | No entry for a recipient that no longer waits |
| 17 | A damaged entry holds back every recipient of its message in that domain | patch | It holds back its own. A store that fails holds back all, as before |
| 18 | The guide says that no number of refusals closes a session, and the limit of commands does | patch | Transactions whose every recipient is suppressed do not count as idle, up to `SUBMISSION_SUPPRESSED_TRANSACTIONS_MAX`. The guide says that there is an end |

Second review, of the whole on top of stories 5.5b to 5.9b, 2027-01-01.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 19 | A status a relay made up from a bare 550 suppresses a live address | patch, medium-high | The answer the report repeats has to say by itself that the address is none. A policy in it counts for the alert |
| 20 | Mail that waits for a domain that is hosted here meanwhile ends as suppressed, while a new submission is taken | patch, low | The worker does not look for such a domain |
| 21 | The guides copy the limits of the records and of the alert by hand | patch, low | A test compares those of `bounces.md` with the constants, and the threat model names them |
| 22 | The spec says that the e2e test of a dead address is in `smoke` | patch, trivial | It is in `mail` |

## Design Notes

- **Needs of 5.2 and 5.4b:** `delivery_records.message` may be null; an index by status and time; the event has the codes and the command they answer, and the one before an expiry has the last answer. `finish` classifies by itself, so its signature stays. Story 5.4b makes every refusal before `MAIL` temporary, so a blocked server shows as an expiry.
- **Why 5.1.2 does not suppress.** Nobody receives mail for a domain that is gone, so it costs no reputation, while a domain that lapsed for a day would be shut out for 180.
- **Why a bare 550 does not.** RFC 5321 uses it for a missing mailbox and for policy alike. The price: some large receivers name no code, and their dead addresses keep failing. The history shows them.
- **For 5.12:** "unsubscribed" is another cause of the same list. It replaces a bounce and has no expiry, so the expiry is computed for the cause of a bounce alone.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh kills`, `audit`, `fuzz` -- expected: exit 0
- `sh tests/e2e/run.sh mail` -- expected: exit 0
