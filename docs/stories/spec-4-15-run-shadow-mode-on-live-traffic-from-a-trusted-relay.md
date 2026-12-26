---
title: 'Story 4.15: Run Shadow mode on live traffic from a Trusted relay'
type: 'feature'
created: '2026-12-25'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/docs/stories/spec-4-1-score-every-message-and-decide-inbox-junk-or-refusal.md'
  - '{project-root}/.claude/rules/rust.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Nobody knows how the filter does on real mail before that mail depends on it.

**Approach:** The live server sends a copy of its inbound mail here, each recipient marked with a suffix no real address can have. A path of its own, which cannot deliver, judges it, keeps a sealed sample and counts. The criteria of story 4.15 apply, as read under Design Notes.

## Boundaries & Constraints

**Always:**
- **The mark.** A copy for `user01@example.org` is addressed to `user01@example.org.shadow.invalid`. `.invalid` is reserved (RFC 2606): no real mail has it. The mark, not the relay, makes a copy: the same relay may bring real mail beside.
- **At `RCPT`,** before any address is looked up:
  - Marked, from the Shadow source: taken, whether its domain or account exists here or not. No wait, no refusal, no count of guesses, no class of transaction.
  - Marked, from anybody else, or while the mode is off: `550 5.7.1`, counted.
  - Not marked: mail as today.
  - Marked and not marked in one transaction: the later kind gets `452 4.5.3`.
- **Held by types.** `smtp` hands over a `ShadowCopy`, not a `Message`. `delivery::shadow::judge` takes it and gives verdicts. `ShadowCopy` has no conversion to a `Destination`, and `judge` no way to `Commit`, `Reception` or the queue. `Origin` gets no variant.
- **Judged as real mail:** the same layers, thresholds, time and memory, with the original client that `XFORWARD` or `XCLIENT` gave. Refusals are withheld. Two copies at once at most (`SHADOW_JUDGED_AT_ONCE`).
- **Recipients.** One verdict for each account the recipients lead to, by its own books and layers, and one for all those who lead to none. There the account layers are "not evaluated", cause `no-account`.
- **What is not written:** greylist, rejection log, silences of accounts, counters of live mail.
- **What leaves the host** is what a real reception asks: DNS of the sender, lists, digests. The documentation says so first: a sender who watches their nameserver sees a second server ask, and the services count a message twice.
- **The answer.** `250` once the message is counted and its sample row committed. A sample that cannot be kept (full, too large, no room on the disk, a failed write) is counted by cause and still gets `250`: a copy is worth nothing to its sender. `451` only when the message was not judged: stop, timeout, no spool. No bounce, ever.
- **Setting** `spam.shadow.source`: one address, empty by default, live, audited, marked as weakening security. The address has to be in `smtp.inbound.trusted_relays`; taken off that list, it has no effect.
- **Stopping is not ending.** Emptying the setting stops the copies and keeps the sample. `tabellarius admin shadow end` destroys it, once it told the number of labels and got a yes. The mode ends by itself 90 days after its first copy; an alert says so 14 days before.
- **End.** Copies stop. One batch of `global.db` holds the report, `DestroyShadowDek`, the emptied setting and the audit entry. Then the files go. At a start, files in `shadow/` without a live key are removed.
- **Sample.** `shadow/sample.db` (journal tables of `spam`) and `shadow/blobs/`, under the Shadow DEK, made with the first copy. No backup, dump, replay or freshness record has them. A restored server starts with an empty sample and says so. The wrapped key stays in the op log and in backups until these go, and opens nothing that is left.
- **Bounds:** 5,000 messages, 2 GiB, 10 MiB for one message.
- **A fair draw.** Each message gets a random number. When the sample is full, the highest number leaves, from the kind (would go to Junk or be refused; the rest) that is over its share: 1,500 and 3,500 messages, and the same parts of the bytes. A kind may use the room the other leaves. What is kept is a uniform draw of each kind, but for the messages that are too large. A labeled message never leaves.
- **Counts,** by ISO week (UTC), whatever the sample keeps: messages; verdicts by decision; refusals withheld by reason; waits and deferrals withheld; each layer's evaluations and causes; copies without a client address; messages not kept, by cause.
- **Report,** `spam_shadow_reports`, op-logged in `global.db`, kept for good: these counts, the labels by week and decision, thresholds, layers in service, versions of the server. No address, domain, subject, id or account.
- **`admin shadow status`** shows the mode, the source, first and last copy, days left, the sample, the counts, and what is wrong: no copy for 24 hours (an alert too), no client named, layers that fail. Each start logs that the mode is on.
- **Content origin.** It serves a message of the sample for the principal `ShadowSample`, with the same page, headers and limits as for an account. 4.16 issues the URLs. Once the mode ends they open nothing, and an answer under way stops at its next piece.
- Limits are in `types::limits`. No address, subject or mark in a log, a metric or a `Debug` form.

**Never:**
- A copy taken by the address of the relay alone; a client read from a `Received` header; `always_bcc`; new software on the live server; judging a sample again; a new Rust dependency.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Copy, mode on | 3 recipients, 1 account here | `250`, 2 verdicts, no Mailbox changed | N/A |
| Real mail, same relay | mode on | delivered | N/A |
| Copy, mode just turned off; or from a stranger | same session; any | `550`, nothing stored | counted |
| Would be refused, `abuse@` among others | DMARC `reject` | `250`; refused for the others, Junk for `abuse@` | N/A |
| Relay without `XFORWARD` | any | judged; SPF and client checks counted as not evaluated | `status` says it |
| Stop while judged | mode on | `451`, not counted | N/A |
| Kill during the end | any step | next start: no key, no file, one report | N/A |

</frozen-after-approval>

## Code Map

- `crates/smtp/src/session.rs:566` `rcpt`, `:901` `deliver`; `server.rs` `Site`, `Deliver`
- `crates/delivery/src/pipeline.rs:524` `judged`, `:554` `filed`, which touches `silences`
- `crates/spam/src/filter.rs:272`, `:362`; `findings.rs` `Cause`; `record.rs` `VerdictRecord`; `family.rs`, whose first ops come with 4.11
- `crates/tabellarius/src/inbound.rs:253` `store`, which writes greylist and log
- `crates/store/src/database.rs:288` `DatabaseName`; `rotation.rs:299` `add_shadow_dek`; `keyring.rs`, where no op destroys one; `lifecycle.rs:911`; `blobs.rs`
- `crates/content/src/serve.rs:231` the 404; `shares.rs` `Site`; `files.rs:63` `look_at_blob`
- `tests/e2e/peer-mta/Dockerfile`, `process_tests/inbound/relayed.rs`

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- limits of the sample; mark, two alerts
- [x] `crates/store` -- the Shadow database and blobs, open while their key lives; `DestroyShadowDek`; removal of the tree, at the end and at a start
- [x] `crates/spam` -- verdict without an account; sample, draw, counts, report and its op; for 4.16: the sample by kind in the order of the draw, a message with its verdicts, `label`, the running report
- [x] `crates/smtp`, `crates/delivery` -- marked recipients, `ShadowCopy`, `judge`
- [x] `crates/content` -- the sample as a source of messages
- [x] `crates/admin`, `crates/audit`, `crates/tabellarius` -- setting, `status`, `end`, alerts, metrics of their own, 90 days
- [x] golden fixtures, replay generator, kill loop of the end
- [x] `docs/operations/shadow-mode.md`, whose Postfix commands the e2e harness runs as they stand
- [x] spine AD-9, AD-28; PRD FR-35; spine AD-4, epics 4.15, 4.16; threat model; `docs/testing.md`; `CHANGELOG.md`

**Acceptance Criteria:**
- Given one message for each outcome of the filter, when each is judged as a copy, then every op-logged, derived and journal table of the other databases, found through the registry, is as before, but for the keyring at the first copy
- Given the same messages, when they arrive as copies and as real mail, then the scores are equal and the test nameserver was asked the same names
- Given a forged sender whose server listens, when a copy has any outcome, then nobody connects to it
- Given a `ShadowCopy` given to `Delivery::deliver` or `Reception::receive`, then it does not compile (`compile_fail`)
- Given 20,000 messages in any order of kinds, then the kept ones of each kind are spread over the weeks as the kind was, within the bounds
- Given an ended mode, then no file is in `shadow/`, the keyring has no key of it, and no address of the corpus is in the report
- Given Postfix with the documented configuration and this server refusing connections, silent, or answering `451`, when mail arrives, then its real recipients have it as without the copy, its queue is empty after the first try, and no bounce is written

## Design Notes

**Why a mark.** At the Cutover the same relay brings real mail. With a setting that names a relay alone, forgetting it means `250` for mail nobody gets. With the mark, neither that nor the opposite mistake costs or delivers anything.

**Postfix.** 3.0 or later, by its manual and source; the harness runs that of Debian 12.
- A second `cleanup` service with `recipient_bcc_maps` adds the marked address. Only the service on port 25 uses it (`cleanup_service_name`), so mail that Users submit is not copied.
- A transport `shadow`, chosen by the suffix in `transport_maps`: `smtp` with `smtp_send_xforward_command=yes`, TLS required, short timeouts, 4 processes. A message comes once for up to 50 recipients.
- A copy that fails is given up at once: `smtp_delivery_status_filter` turns `4.x.x` into `5.x.x`, and `shadow_destination_concurrency_failed_cohort_limit=0` keeps the queue manager from holding the next ones. Postfix sends no report for an automatic BCC. Without this, a dead shadow server leaves up to 5 days of mail in the live queue, whose lifetime is one for all transports.
- So the copies that come while this server restarts are lost: a gap in a sample, no lost mail.
- A broken map has the live server defer its own mail. The document tests each with `postmap -q` first, and gives the way back.

**After the review.** What replaces the above where they differ:
- *The transport* has 20 processes, every wait set, and up to 100 recipients for each copy. The page gives a volume a day, 20 connections for a day over the sum of the longest waits. It is under `qmgr_message_active_limit`, so even a day of copies at once holds no live mail.
- *Bounces.* A filter behind the queue may lose `NOTIFY=NEVER`. A check cannot know what a filter does with it, so the service by which mail comes back sets it again: `smtpd_command_filter` for marked recipients, with DSN offered there. A `bounce_service_name` of the transport's own does not work (Postfix refuses the name, and the copy stays). With `pipe`, the mail comes back through `sendmail`, where nothing can be set for certain: the page stops.
- *The first copies* are of one address and lead nowhere, so that a bounce is seen by the Operator and nobody else.
- *Every step* can be run again, and has its own way back. Each looks first for what it stands on: `check` writes these questions to one file, `/etc/postfix/shadow.sh`, which Postfix does not read and the others run.
- *The end by itself* waits until the alert was raised for its 14 days while the server ran, by the clock of the store. Two times of the store decide: the earliest begins the alert, the latest takes it back and dates the mode. So a clock that is behind for a moment shortens nothing.
- *A refused copy* of somebody who is no Trusted relay is counted apart and is no problem: anybody can name a marked address.
- *An account that knows something* is asked for a copy as for mail, and learns nothing of it. The sample is no Mailbox: what learns from Mailboxes (4.12) or counts authors by the messages of an account (4.10) does not meet it. The test that compares every row takes its tables from the store, so it holds for theirs too.
- *A beginning that is cut* leaves a mark beside the sample, and is made whole at the next start or copy. A restored server has no such mark, and is told apart by that.
- *Ids* of messages are drawn, so that a URL opens nothing of a later mode.

**What never comes here.** What the live server refuses during SMTP: a milter that rejects (rspamd) has the message before the queue, where the copy is made. The page says what the sample lacks then.

**Two recipes.** A Modoboa has amavis behind the queue when its installer is old, and rspamd as a milter when it is new. An Operator finds out which one runs with the check below.
- Behind the queue: a `content_filter` takes a message whole, for all of its recipients, and Postfix has no way for the copy to pass beside it. So amavis is told that marked addresses want everything, and the page says what is missing until then. `no_address_mappings` on port 25 has no copy made there: the page does not fit such a server, and says so.
- Milter: the copy is made of what it lets through.
- Each is tested against a real Postfix: with the real amavis and SpamAssassin, since the step is a configuration of amavis and a stand-in would prove nothing of it, and with a milter of the harness that rejects.
- The page starts with a check of `postconf` lines alone, which changes nothing of Postfix and says which recipe is theirs.

**Not measured yet.** Before the import (epic 6) no account has contacts, statistics or older mail, and every author is a first contact. Status and report say so.

**For 4.16.** Proposing in the order of the draw makes what is labeled a uniform draw too. A message is missed spam when it is labeled spam and one of its verdicts is Inbox; a false positive when it is labeled wanted and one is Junk or refused. With 10 percent of the rest labeled, "none missed" does not show "one a week at most": the report has to give the share labeled, and the view a quick way to label all.

**Criteria read otherwise than written:**
- *Origin `Shadow`:* a function of its own. An origin leaves one `match` between a copy and a Mailbox.
- *The setting* names who may bring marked copies, not a relay whose every message is one.
- *`250` after the sample write:* also without a sample; `451` when nothing was judged.
- *Up to 5,000, beyond that counted:* the first 5,000 may be over within days, and SM-3 needs two weeks.
- *Turned off means destroyed:* two acts, or one setting would destroy weeks of labels.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh kills`, `throughput`, `memory` -- expected: exit 0
- `sh tests/e2e/run.sh mail`, `smoke`, `shadow` -- expected: exit 0
