---
title: 'Story 4.13: Compute the Spam metric per account and week'
type: 'feature'
created: '2026-12-25'
status: 'ready-for-dev'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/docs/stories/spec-4-12-learn-from-junk-moves-made-in-any-client.md'
  - '{project-root}/.claude/rules/rust.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Nobody can say how often the filter is wrong.

**Approach:** A mistake is a message on which the filter and the last word of the User disagree. The learner of 4.12 keeps one row for each such message, and takes it away when they agree again. The metric counts rows: nothing is added up, so nothing drifts. The criteria of story 4.13 apply, as read under Design Notes.

## What counts

| Verdict of the filter | Last word of the User (4.12) | Counted as |
|---|---|---|
| Inbox | spam | missed spam |
| Junk | wanted | false positive; apart when the verdict has a Known correspondent |
| Inbox | wanted, taken back, none | nothing |
| Junk | spam, taken back, none | nothing |
| none (appended, imported, older than the filter) | any | nothing |

## Boundaries & Constraints

**Always:**
- **Table `spam_mistakes`,** op-logged, `account.db`, owner `spam`: message id (unique), week, kind (missed, false positive, false positive of a Known correspondent), date of the word. One row for a message, however many copies and moves it has.
- **Table `spam_weeks`,** op-logged, `account.db`: week, messages the filter put in the Inbox, and in Junk. The learner adds them up from the `DeliverMessage` ops of a page, in the batch that has the watermark, so each counts once.
- **Every word counts here,** those past the daily bound of the statistics included. *Kept* mail is no word: it never changes the metric.
- **The decision of the filter** counts, not the Mailbox. A rule (epic 9) that files a message elsewhere changes nothing.
- **The week is that of the reception,** ISO 8601, in UTC, for the mistakes and for the messages. A move made later changes the week the message came in.
- **Known correspondent** as the verdict has it: `Standing::Known`, whatever the proof. What the address became since does not count.
- **A row outlives its message:** deleting mail does not improve the filter. It has no address, subject or client.
- **Kept 400 days** after the end of the week, then pruned by an op with an absolute cutoff, in the daily pass. An account that is deleted takes its figures with it.
- **Admin API** `POST /spam/metric`, over the socket: one account or all, a range of weeks. One page has 100 accounts, read one after the other without keeping their databases open. Its types are those the report of Shadow mode uses for the same figures (4.15, 4.16).
- **CLI** `tabellarius admin spam metric [ADDRESS] [--from 2026-W50] [--to 2026-W52]`, the last 8 weeks by default, with the JSON form the other commands have. For each account and week: messages judged, put in Junk, missed, false positives, false positives of Known correspondents.
- **It says what the figures are worth:**
  - the week under way is marked;
  - how far the learner is, when it is behind: "moves up to ... are counted";
  - the date of the last Junk move of the account, or that there is none: a zero from somebody who never sorts proves nothing;
  - no total over accounts for a rate, only sums.
- **`--messages`,** for one account: each mistake with its date, kind and present place, for `admin spam explain`. A message that is gone says so. Audited as the reading of a verdict is; the figures alone are not.
- An account that cannot be read is named as such, and the others are shown.
- Limits are in `types::limits`. No figure of an account in a log line or a metric.

**Never:**
- A counter that goes up and down; a guess from a deletion; a Prometheus metric (15.5); a score of Users; a new dependency.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Inbox to Junk | verdict Inbox | 1 missed | N/A |
| The same, then back | any time later | 0 missed, 0 false positive | N/A |
| Junk to Inbox, to Junk, to Archive | verdict Junk | 1 false positive | N/A |
| COPY to Junk, EXPUNGE of the Inbox a week later | verdict Inbox | 1 missed | N/A |
| Deleted from the Inbox; Junk emptied | any | nothing | N/A |
| Junk to Trash | verdict Junk | nothing | N/A |
| Received Sunday 23:59 UTC, moved on Monday | any | the week of the Sunday | N/A |
| Moved three weeks later, after a holiday | 30 messages | the weeks they came in | N/A |
| Message filed before the filter existed | no verdict | nothing | N/A |
| Moved to Junk, destroyed before the learner came | learner behind | not counted, 4.12 counts it as gone | N/A |
| Years | 2026-12-31, 2027-01-01 | both 2026-W53 | N/A |
| Account deleted | any | no figure | N/A |

</frozen-after-approval>

## Code Map

- `crates/spam/src/learning/` (4.12): the word on each message, the batch of a page, the daily pass
- `crates/spam/src/record.rs` `VerdictRecord::decision`, `standing`; `family.rs`
- `crates/store/src/deliver_message.rs` the verdict in the op, `received_at`
- `crates/spam/src/shadow/report.rs` (4.15): weeks and counts, whose week type is shared
- `crates/admin/src/spam.rs:406` an audited reading; `crates/tabellarius/src/command_line.rs:574` `SpamCommand`; `spam_reports.rs`

## Tasks & Acceptance

**Execution:**
- [ ] `crates/types` -- the ISO week, taken from 4.15 if it is there first; limits
- [ ] `crates/spam/src/learning/metric.rs` -- `mistake(decision, standing, word)`, pure; both tables, ops `SetMistakes`, `CountWeeks`, `PruneSpamMetric`; reads
- [ ] `crates/spam/src/learning/` -- both in the batches of the learner
- [ ] `crates/admin`, `crates/tabellarius` -- route, command, its text and JSON
- [ ] golden fixtures, `registered-ids.txt`, replay generator, lifecycle entries (`Activity`, 400 days, the prune and `AccountDestruction`, residue)
- [ ] epics 15.5 (Design Notes); PRD NFR-23, glossary; spine AD-4; `docs/operations/spam-learning.md`, `docs/testing.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given random deliveries, moves, copies, undos, expunges and kills, in any split into turns, then the figures equal those of a model that knows, for each message, the decision and the last word
- Given every pair of decision and word, then `mistake` gives the row of the table above
- Given a page that is learned twice after a kill, then no week counts a message twice
- Given the dates around the ends of 2020, 2026 and 2032, then the week is that of ISO 8601
- Given 50 accounts of which 45 are closed, when all are asked about, then the memory after it is that before, within what the memory tier allows
- Given a row past its time, then the daily pass removes it, and a replay gives the same tables
- Given `--messages` for one account, then the audit log has the reading before the answer has it

## Design Notes

**What the owner needs to trust the filter.** SM-3 is measured on the labeled sample of Shadow mode (4.16), since nothing is delivered then. SM-4 is measured here, over four weeks after the Cutover: at most one missed message a week, and no Known correspondent in Junk. A figure without the number of messages says little, hence `spam_weeks`; a zero without a hand that sorts says nothing, hence the date of the last move. Both views have the same columns, so that before and after can be compared. Refused mail is in no figure here: its log is `admin spam rejections`.

**Reception, not move.** The metric judges the filter, not when the User had time. By the date of the move, a holiday makes one terrible week and three perfect ones. The price: a past week can still change, by the moves that come late.

**Why no counter.** Undo, repeats, two copies and a page learned twice each need a rule to correct a counter, and one mistake stays for good. A row is there or not. 10,000 moves are 10,000 rows of some 30 bytes. The two totals of `spam_weeks` only go up, in the transaction of the watermark.

**400 days** is a year and a month: the same season can be compared. The portal (11.9) opens each counted message, so it needs rows and not sums.

**Prometheus (15.5).** Mistakes can be taken back, and a counter may not go down. The export has to be a gauge over the last whole weeks. The epic says so now.

**Criteria read otherwise than written:**
- *A move out of Junk is a false positive:* only when the filter put the message there. A User who takes back their own move found no mistake of the filter.
- *Incremented in the week:* the week of the reception.
- *Apart when the sender was a Known correspondent:* it is also in the total of false positives, and both are shown.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh kills`, `memory` -- expected: exit 0
- `sh tests/e2e/run.sh` -- expected: exit 0
