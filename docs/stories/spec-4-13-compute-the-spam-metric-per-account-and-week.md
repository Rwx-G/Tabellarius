---
title: 'Story 4.13: Compute the Spam metric per account and week'
type: 'feature'
created: '2026-12-25'
status: 'in-review'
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
| Junk | spam, none | nothing |
| none (appended, imported, older than the filter, of a later build) | any | nothing |

*Taken back* takes away a missed spam and never a false positive. A client that copies a message out of Junk and expunges it there an hour later says *wanted*, then *taken back*: the User still corrected the filter. The word *nothing* (spam, then taken back, read together) takes away either.

The name, the formula and SM-3 and SM-4 are those of the PRD. This table says which moves are the correction of a verdict.

## Boundaries & Constraints

**Always:**
- **Table `spam_mistakes`,** op-logged, `account.db`, owner `spam`: message id (unique), week, kind (missed, false positive, false positive of a Known correspondent), date of the word. One row for a message, however many copies and moves it has.
- **Table `spam_weeks`,** op-logged, `account.db`: week, messages the filter put in the Inbox, and in Junk. The learner adds them up from the `DeliverMessage` ops of a page, in the batch that has the watermark, so each counts once.
- **Every word counts here,** those past the daily bound of the statistics included. *Kept* mail and obvious spam are no word: they never change the metric.
- **The decision of the filter** counts, not the Mailbox. It is the one stored with the message, never made again from the score: what bounds the points (`MOST_OF_ALL`), protects a sender or withholds a refusal has had its say in it. A rule (epic 9) that files a message elsewhere changes nothing.
- **The week is that of the reception,** ISO 8601, in UTC, for the mistakes and for the messages. A move made later changes the week the message came in.
- **Known correspondent** as the verdict has it: `Standing::Known`, whatever the proof. What the address became since does not count.
- **A row outlives its message:** deleting mail does not improve the filter. It has no address, subject or client. When a later word comes and the message is gone, the row tells the decision.
- **`admin spam forget` changes no figure.** The filter forgets what it learned; that it was wrong stays true. So the metric also counts the deliveries and words of before that `StartOver` hides from the statistics.
- **Table `spam_metric`,** op-logged, `account.db`, one row: when the counting began, and the date of the last word of the User.
- **Shadow mode counts apart.** A copy has no `DeliverMessage` and no place in an account, so it reaches none of these tables. Its figures are those of the sample (4.16).
- **An op is written only when a page has something to count,** or the learner would write each day about what it wrote the day before.
- **Kept 400 days** after the end of the week, then pruned by an op with an absolute cutoff, in the daily pass. An account that is deleted takes its figures with it.
- **Admin API** `POST /spam/metric`, over the socket: one account or all, a range of weeks. One page has 100 accounts, read one after the other without keeping their databases open. A week is its Monday at midnight UTC, as in the report of 4.15. The three figures are one type of `spam`. The report of 4.16 has its own (`WeekLabels`): it counts labels, over all the verdicts of a message.
- **CLI** `tabellarius admin spam metric [ADDRESS] [--from 2026-W50] [--to 2026-W52]`, the last 8 weeks by default, with the JSON form the other commands have. For each account and week: messages judged, put in Junk, missed, false positives, false positives of Known correspondents.
- **It says what the figures are worth:**
  - the week under way is marked, and so is the one in which the counting began, unless it began on its first day;
  - from when on deliveries and moves are not counted yet, if there are any. This is common: a delivery wakes no learner, so in an account where nobody moves anything they are counted once a day;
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
| COPY from Junk to the Inbox; EXPUNGE of Junk an hour later, another page | verdict Junk | 1 false positive | N/A |
| Moved to Junk by the User, then back | verdict Junk first taken out | 1 false positive, not 2 | N/A |
| Obvious spam learned, never moved | verdict Junk | nothing | N/A |
| 10,000 moved to Junk at once | verdict Inbox | 10,000 missed, though 500 are learned | N/A |
| Counted as missed, message destroyed after it was moved out of Junk | row there, message gone | 0 missed | N/A |
| `admin spam forget`, before the learner read the last moves | any | they are counted, not learned | N/A |
| Copy of Shadow mode, for an account that is here | any verdict | no figure of the account | N/A |
| One message for 2 accounts, both move it | verdict Inbox twice | 1 missed in each | N/A |
| Received Sunday 23:59 UTC, moved on Monday | any | the week of the Sunday | N/A |
| Moved three weeks later, after a holiday | 30 messages | the weeks they came in | N/A |
| Message filed before the filter existed | no verdict | nothing | N/A |
| Moved to Junk, destroyed before the learner came | learner behind | not counted, 4.12 counts it as gone | N/A |
| Years | 2026-12-31, 2027-01-01 | both 2026-W53 | N/A |
| Account deleted | any | no figure | N/A |

</frozen-after-approval>

## Code Map

- `crates/spam/src/learning/` (4.12): the word on each message, the batch of a page, the daily pass
- `crates/spam/src/learning/learner.rs` `page` (skips up to `since_seq`, reads ops of Users alone), `teach`, `Lesson::read_to`; `word.rs` `Says`
- `crates/spam/src/record.rs` `VerdictRecord::decision`, `standing`; `family.rs`: op numbers 14 to 16 are free
- `crates/store/src/deliver_message.rs` the verdict and the date in the op, which need a reader; `verdicts.rs` `JudgedCopy`, which has no date of reception yet
- `crates/spam/src/shadow.rs` `week_of` (4.15), private; `shadow/report.rs` raw counts
- `crates/admin/src/spam.rs:406` an audited reading; `crates/tabellarius/src/command_line.rs:574` `SpamCommand`; `spam_reports.rs`

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- the ISO week: its Monday (moved from `shadow.rs`, which uses it from there), its `2026-W53` form read and written; limits
- [x] `crates/spam/src/metric.rs` and below it -- `mistake(judged, before, side)`, pure; the three tables, ops `SetMistakes`, `CountWeeks`, `PruneMetric`; reads
- [x] `crates/spam/src/metric/count.rs` -- the consumer: mistakes, weeks and watermark in one batch
- [x] `crates/admin`, `crates/tabellarius` -- route, command and its text
- [x] golden fixtures, `registered-ids.txt`, replay generator, lifecycle entries (`Activity`, 400 days, the prune and `AccountDestruction`, residue)
- [x] epics 4.13 (readings below), 14.2 (a week is read again when it is confirmed); PRD NFR-23 (400 days) and the definition of the Spam metric (a false positive is of a message the filter itself had put in Junk), nothing else in the PRD; spine AD-4; `docs/operations/spam-learning.md`, `docs/testing.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given random deliveries, moves, copies, undos, expunges and kills, in any split into turns, then the figures equal those of a model that knows, for each message, the decision and the last word
- Given every pair of decision and word, and every row there may be before it, then `mistake` gives what the table above says
- Given an account that is told to forget at any moment of that history, then its figures are the same as without
- Given the copies of Shadow mode for an account, whatever their verdicts, then its three tables stay empty
- Given an account where nothing happens for ten daily passes, then the metric writes no op
- Given a page that is learned twice after a kill, then no week counts a message twice
- Given the dates around the ends of 2020, 2026 and 2032, then the week is that of ISO 8601
- Given 50 accounts of which 45 are closed, when all are asked about, then the memory after it is that before, within what the memory tier allows
- Given a row past its time, then the daily pass removes it, and a replay gives the same tables
- Given `--messages` for one account, then the audit log has the reading before the answer has it

## Design Notes

**What the owner needs to trust the filter.** SM-3 is measured on the labeled sample of Shadow mode (4.16), since nothing is delivered then. SM-4 is measured here for what Junk moves tell, over four weeks after the Cutover: at most one missed message a week, and no Known correspondent in Junk. The weekly look at Junk and at the rejection log is the other half of SM-4 (14.2): this story never says that SM-4 is met. A figure without the number of messages says little, hence `spam_weeks`; a zero without a hand that sorts says nothing, hence the date of the last move. Both views name the three figures alike, but they do not count alike. Shadow mode counts a message once, whatever the number of its accounts, takes a withheld refusal for a false positive, and knows nobody before the import. The documentation says so. Refused mail is in no figure here: its log is `admin spam rejections`.

**Reception, not move.** SM-4 speaks of the spam that reaches the Inbox in a week, so the week is that of its arrival. The metric judges the filter, not when the User had time. By the date of the move, a holiday makes one terrible week and three perfect ones. The price: a past week can still change, by the moves that come late. Story 14.2 records a week when it ends and the Operator confirms it after a look at Junk: it has to read the figures at that moment, after the moves this look led to.

**What it cannot see.** A message moved to Junk and destroyed within the seconds before the learner reads it has no verdict left; 4.12 counts it (`gone_before`). A client that moves mail to Junk by its own filter counts as the User, as it does for learning: the documentation says to turn that filter off, and why it matters for this figure.

**Why no counter.** Undo, repeats, two copies and a page learned twice each need a rule to correct a counter, and one mistake stays for good. A row is there or not. 10,000 moves are 10,000 rows of some 30 bytes. The two totals of `spam_weeks` only go up, in the transaction of the watermark.

**400 days** is a year and a month: the same season can be compared. The portal (11.9) opens each counted message, so it needs rows and not sums.

**Prometheus (15.5).** Mistakes can be taken back, and a counter may not go down. The export has to be a gauge over the last whole weeks. The epic says so now.

**Criteria read otherwise than written:**
- *A move out of Junk is a false positive:* only when the filter put the message there. The formula of the PRD counts Junk moves out of Junk. A User who takes back their own move, or takes out a message that was imported into Junk, corrected no verdict.
- *Incremented in the week:* the week of the reception.
- *Apart when the sender was a Known correspondent:* it is also in the total of false positives, and both are shown.

**As built (2026-12-26).** Where these lines and the frozen part differ, these hold.
- *The last word* is where the User has the message since they moved it, as the ops of 4.12 log it (`Side` in `crates/spam/src/metric.rs`): in Junk, kept, or among what a client calls spam. It does not ask what was said before. So a move out of Junk that was undone and done again counts as it ends, for the figures as for the User. `Said` is what the moves of a page make of a message, and since when: `mistake` of the tasks is in it, and a page that ends elsewhere says the same.
- *A consumer of its own,* `spam-metric`, with its watermark in `account.db`, and not the batches of the learner: `StartOver` hides from the learner what the figures still count. It reads before the learner does, in the same turn and with the same bound of messages.
- *What is gone before it is read* counts too, against the matrix and *What it cannot see*. The figures are made of the log alone: `spam_judged` has a row for each judged message, written when its delivery is read (its number, when it came, and what the filter would have done wrong), and no figure asks for the verdict beside the message. The row goes when the message is destroyed, or after 400 days. It is some 25 bytes a message.
- *Tables:* `spam_mistakes` has the moment of reception, from which the week is known, and that of the move. The names of the kinds are `missed-spam`, `false-positive` and `known-false-positive`. The ops are `SetMistakes`, `CountWeeks` and `PruneMetric`, in `metric.rs` and below it.
- *The time* is that of the learner: what is pruned goes by the mark of the store, and no message and no move is dated later than the clock, or than one day after that mark.
- *A mail client with a filter of its own* (approved 2026-12-26): one line says so when five missed messages at least, and half of all of them, were moved within 30 seconds.
- *50 accounts* are in a page of the API, and not 100.
- *No JSON form:* no command of the CLI has one. The admin API answers in JSON.
- *Closed accounts:* the database of an account that was closed is closed again before the next one is read, so to ask about all of them takes the memory of one. Measured on 2026-12-26 with 400 accounts: 3 MB more, and 291 MB when they stay open. Their old figures go like those of the others.
- *Not counted yet* is asked of the log up to the first thing that counts, past whatever else is there.
- *All accounts together* says how many are missing from the sum because they cannot be read.
- *The last move* is one into Junk or out of it. A mark that a message is deleted, put on or taken off, is none.
- Moves logged before the payloads of 4.12 say where a message is are not counted.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh kills`, `memory` -- expected: exit 0
- `sh tests/e2e/run.sh` -- expected: exit 0
