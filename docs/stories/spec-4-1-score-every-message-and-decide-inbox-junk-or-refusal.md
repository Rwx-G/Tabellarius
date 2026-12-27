---
title: 'Story 4.1: Score every message and decide Inbox, Junk or refusal'
type: 'feature'
created: '2026-12-24'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/.claude/rules/rust.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** All mail goes to the Inbox. Nothing scores it, refuses it or says why.

**Approach:** The crate `spam` runs layers, decides, and owns the verdict record and the rejection log. `delivery` asks it twice: once for the message, before anything is stored, and once for each account, before the op is built. Every criterion of story 4.1 in `docs/prd/epics.md` applies, as read under Design Notes. No layer is built here.

## Boundaries & Constraints

**Always:**
- **Two kinds of layer, two types.** A `ServerLayer` sees the message and its envelope, and gives `ServerFindings`. An `AccountLayer` also sees the account, the tag and the server findings, and gives `AccountFindings`. The function that refuses takes no `AccountFindings`: a per-account signal cannot refuse, by type.
- **A layer** is one `async` function with a static name and a time budget. Lookups are awaited. Work on the bytes goes through `compute`, on the blocking pool of the store, and gets a `Budget`, whose `step()?` it calls in each loop over the message.
- **Rounds.** Layers run in ordered rounds, those of a round at once. A round reads the findings of the ones before.
- **Findings:** signals (`layer`, `name`, `score`, `detail`), hard signals, "file to Junk whatever the score", and for each layer whether it was evaluated. Scores are whole hundredths of a point.
- **Refusal** has a closed set of reasons, the five of FR-27, each with a stable code and one fixed `550 5.7.1` text. A layer raises a hard signal; only the core makes "score too high".
- **Protection.** Before a refusal for the score alone, a `Protection` is asked for each account. One that protects, or cannot answer, has the message accepted; accounts without protection file it to Junk. It also caps a protected account below Junk. Hard signals pass over it.
- **Decision,** one pure function: a withheld hard signal or "file to Junk" gives Junk; else protection gives the Inbox; else a withheld score refusal, or a score at or above the threshold, gives Junk.
- **`postmaster` and `abuse`:** the first recipient taken sets the class of the transaction, by `Step::Reserved`. A recipient of the other class gets the `452 4.5.3` that exists. For the reserved class every refusal is withheld.
- **Failure.** A layer that panics or is late is "not evaluated", with its cause, counted and never fatal; one that must judge defers the message (4.2). Each runs in a task of its own, aborted with the evaluation. The core holds no lock while a layer runs.
- **Blocking threads.** A late `compute` ends at its next `step`. One that never calls it keeps its thread: that layer is then skipped until it ends, and at two such jobs in the process no `compute` starts. Their memory stays counted.
- **Time:** 5 s for a layer at most, 10 s for an evaluation. No place among the readers is held meanwhile, only memory. A stop during an evaluation gives it up with `451`, nothing stored.
- **Verdict record:** score, both thresholds, signals, layers not evaluated, decision, refusal withheld. At most 8 KiB: the signals with the least weight, whatever their sign, are cut first, those that decide alone last, and it says how many. No text of it in a log or a `Debug` form.
- **Origins:** `Mail` and `Notification` are judged, `Import` and `append` are not, as `Step` has it.
- **Judging changes nothing.** Logging, counting and refusing are for the caller, so Shadow mode (4.15) judges and only records.
- **Settings:** `spam.junk_threshold` (6) and `spam.refusal_threshold` (15), whole points from 1 to 100, live, marked as weakening security.
- **Rejection log:** journal table `spam_rejections` of `global.db`, 30 days, one row for each refusal, 2 KiB at most. It has the time, the pseudonym of the client judged, the sender, the recipients, the reason and the signals. A client network (/24 or /64, as the limiter groups them) has 20 detailed rows an hour, and all of them together 500: a flood does not hide the refusal another sender suffers. Past either, one row for each reason and hour counts the others. The share of a network is counted from the detailed rows of the hour, so the common 500 bounds what is kept of it, and a restart forgets nothing.
- **Nothing is sent** to a sender, whatever `NOTIFY` says.
- Every limit is in `types::limits`.

**Never:**
- A layer in the released server, a cargo feature that adds one, a list of planned layers; a new dependency; a score or a signal in an SMTP reply or a metric; a per-account metric label.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| No layer | the released server | score 0, Inbox; `explain` says no layer was in service | N/A |
| Server score 15 | one or several accounts | `550 5.7.1`, one row, no blob, record or op | N/A |
| Server 5, account 40 | one account | Junk | N/A |
| Hard signal to `abuse@` | reserved class | Junk, reason kept as withheld | N/A |
| `abuse@` then `user01@` | one transaction | second `RCPT` gets `452 4.5.3`, first goes on | sender sends again |
| Layer panics or is late | others give 7 | Junk; layer not evaluated; counted | N/A |
| Layer with `MUST_JUDGE` gives no report (added by 4.2) | not refused | deferred; layer not evaluated; counted | N/A |
| Rejection log full or failing | a refusal | still refused | error logged, counted by the store |
| One client floods, another sender is refused once | the same hour | 20 rows of the first, the row of the second, one row that counts the rest | N/A |
| Killed after the record | several accounts | copies use the server findings of the record | N/A |
| Op or record of an older build | replay, open record | replays; no verdict / no server findings | N/A |
| Verdict of a later format | `explain` | says a later version wrote it | N/A |

</frozen-after-approval>

## Code Map

- `crates/smtp/src/session.rs:488` `rcpt`, `:720` `deliver`; `server.rs:191` `Outcome`; `reply.rs:87` the `452`
- `crates/tabellarius/src/inbound.rs:197` `Deliveries::store`, `:334` `TextGate`: passes its point of no return when the text is read, which has to become "the evaluation ended"
- `crates/delivery/src/reception.rs:143` `receive`: one account or a record; the record path does not read the message today
- `crates/delivery/src/pipeline.rs:125` `ReadMessage::of` consumes the parsed message, which the layers need; `:414` `store`, `:467` the one builder of the op
- `crates/delivery/src/steps.rs:43` `Step::SpamVerdict`
- `crates/store/src/deliver_message.rs:119` `Prepared`, `:256` the Inbox; `remove_messages.rs:270` `destroy`
- `crates/queue/src/message.rs:321` `to_row`: its first byte is a version
- `crates/audit/src/family.rs:739` a family that reads two versions of an op; `crates/search/src/family.rs:136` one without variants
- `crates/auth/src/journal.rs` a journal with a budget of rows for each hour
- `crates/delivery/tests/older_account.rs` an account of an older build

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- `FamilyId::SPAM`, limits with their assertions: evaluation within the patience of a sender and `FAN_OUT_COPY_TIME_MAX`, `compute` jobs within the blocking pool
- [x] `crates/spam` -- layers, rounds, budget, decision, record, rejection log with its prune and search, lifecycle entry; row of `layers.toml` as it is
- [x] `crates/store` -- `DeliverMessage` version 2: the role of the Mailbox and the verdict as opaque capped bytes; op-logged table `verdicts`, its rows removed with the message; version 1 still read
- [x] `crates/queue` -- `AcceptInbound` version 2 and envelope row version 2 with the server findings, opaque; version 1 still read
- [x] `crates/delivery` -- the message judged before the store or the record, each account before its op; the parsed message shared; the place given back during the evaluation; the row memory counts the verdict
- [x] `crates/smtp` -- class of a transaction, `Outcome::Rejected` with its reason
- [x] `crates/audit` -- actions for the reading of a verdict and of the rejection log
- [x] `crates/admin`, `crates/tabellarius` -- `admin spam explain ACCOUNT (--message-id ID | --mailbox NAME --uid N)` and `admin spam rejections [--since --until --sender-domain --recipient --reason]`, paged; settings; `spam_verdicts{decision}` and `spam_layer_failures{layer,cause}`; daily prune
- [x] golden fixtures of the new op versions and of the record format; replay generator with verdicts; kill loop with Junk filing and records
- [x] `scripts/check.sh throughput` -- the pipeline with a filter
- [x] `tests/e2e`, `docs/operations`, `docs/testing.md`, spine AD-4 (`verdicts`) and AD-8 (point of no return), `CHANGELOG.md`

**Acceptance Criteria:**
- Given a layer that loops without `step`, when messages go on arriving, then each is scored by the others in time, and no more than two threads are held
- Given a layer that waits for its whole budget on each message, when small messages come at 10 a second, then the places of the readers stay free
- Given a stop while a message is judged, when the drain ends, then the peer had `451` and nothing is stored
- Given an account of an older build, when it opens, then it takes mail and its older messages have no verdict
- Given a destroyed message, then its verdict row is gone
- Given a message for several accounts, which is now read before it is recorded, when the burst and memory tiers run, then their budgets hold
- Given a store this build wrote, when an older build opens it, then it refuses to start and says why, and changes nothing
- Given `explain` or `rejections`, when the audit entry cannot be recorded, then nothing is shown

## Design Notes

**How later stories plug in.** 4.2 is a server layer of the first round; quarantine is "file to Junk", `reject` a hard signal. 4.3 is the `Protection`. 4.5 is a layer; a refusal at `RCPT` writes the same log. 4.7 to 4.9 are server layers, 4.10 and 4.11 account layers. 4.12 and 4.13 read the record.

**How the record grows.** Its first byte is a format; the rest is `postcard`. `postcard` names no field, so one added in place would misread old bytes. A new field is thus a new format, with the old struct frozen beside it, a conversion and a fixture for each. The store and the queue never read these bytes: neither op changes again, and replay needs no decoder. Layer and signal names are text in the record, so a build explains the signals of a layer it does not have.

**Why the findings go in the inbound record.** Copies are made later. Asking the network again could give each account another answer, or a refusal after the `250`.

**How the criteria are tested.** Layers are written in the tests and given to the constructor of the filter, which takes any list. The released server gives it an empty one, and a test holds that. Refusal, Junk, panic and lateness are tested through real sockets, with the whole inbound server in the test process and a listener standing for the mail server of the forged sender, which must see no connection.

**What an Administrator sees meanwhile.** Mail arrives as before. `explain` shows score 0, the thresholds, the decision and that no layer was in service. The rejection log is empty and says so.

**Criteria read otherwise than written:**
- *End to end.* The released server cannot score, so the Docker suite can reach neither a refusal of the filter nor Junk before 4.2. It gets the forged sender with `NOTIFY=SUCCESS` and with an unknown recipient now. 4.2 adds the other two there; until then the process tests hold them.
- *Throughput.* No layer asks the DNS yet. The tier runs with test layers: one that reads every byte, one that waits as a local lookup does. 4.2 puts the real fixture in their place.
- *Threshold.* "Exceed" and "at" are both written. At or above, for both, as story 4.7 has it.
- *Every refusal.* It means those of FR-27. Unknown recipients and sizes stay in the service log and the counters. A flood past the hourly rows is counted, not detailed.
- *Known correspondent.* "Never refused" depends on an account, and a refusal is for the whole message: hence the question before it.

**What the review changed.** The intent above stands. These points of it are now more precise:
- *Threads.* All work starts in a short lane of two threads, one for each layer at most, for 100 ms. What needs more is stopped there and starts again on a third thread, for long work alone. So the work of a layer is a function that can be called twice (`Fn`), and a filter can lose three threads, not two.
- *Time of a layer.* It goes by while its work runs, or while it waits for the network or the store, not while its work waits for a thread. That wait ends at half of what is left of the 10 s, so the rounds after it have the other half. Work that does not stop ends the wait of the others at once: the layer is "held".
- *Facts.* What a later layer decides on is no signal. The hashes of pictures, the domains of links and the tokens travel as `Facts`, bounded when they are gathered, counted when some are left out, and whole in the record of a message for several accounts, which has 5 KiB more for them. In a record that is too long the texts are cut before any signal is left out.
- *Deferral.* A server layer may have the sender try again: `451 4.7.1`, for story 4.5. A refusal goes before it, a protection holds it back, and mail that is never refused is never deferred. It has a counter (`deferred`) and no row in the rejection log: the message comes back within minutes, a flood of first contacts would take the place of the refusals, and the table of 4.5 knows each of them.
- *Protection in every mode.* It is asked when nothing is refused either. A withheld refusal says whether a protection holds it back, so Shadow mode (4.15) counts only what it would have refused.
- *Refusal at `RCPT`.* `ServerFindings::of_one_layer` gives what its row needs.
- *Borrowed memory.* `Compute::borrow` gives it at once or not at all, out of the memory of the deliveries. It is back when what holds it is dropped, which is the end of the work and not that of the layer.
- *Memory of the messages that are judged.* They hold 60 MiB of the 80 MiB of the small messages at most, with what the layers borrow: a search and a message a client appends never wait for an answer of the filter.
- *Days.* The pseudonyms of a row are of the day the row is dated, not of the moment it is written.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh kills`, `throughput`, `cost`, `memory`, `burst` -- expected: exit 0
- `sh tests/e2e/run.sh` -- expected: exit 0

## Review Triage Log

Independent review of 2026-12-25. No message lost or doubled in 260 forced kills, nothing written to a sender, and no slowdown of the copies.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| M1 | A record cut at 8 KiB changes where a copy goes: signals of zero points go first, and later code reads them | patch | `Facts` for what is decided on, never cut; texts are cut before a signal is left out |
| M2 | One turn for each layer, and the wait for it eats the layer's own time: a slow message a second let 23 of 60 small spam messages through | patch | A short and a long lane, and a time that goes by only while work runs. The same test refuses 60 of 60 |
| M3 | A withheld refusal does not ask the protection, so Shadow mode would count refusals that never happen | patch | Asked in every mode, and the record says when it holds a refusal back |
| M4 | Later stories lack a deferral, findings for a refusal at `RCPT`, facts between layers and memory to borrow | patch | `defer`, `of_one_layer`, `Facts`, `Compute::borrow` |
| L1 | An abandoned job may be counted after the next round began; two tests failed 2 to 4 times in 100 | patch | Counted before `ask` returns. 200 runs of both, no failure |
| L2 | `--since` within an hour hides the count of that hour | patch | The row of an hour is found from any moment of it |
| L3 | Messages being judged can take all the memory a search or an appended message needs | patch | They have 60 MiB of the 80 MiB |
| 8 | The share of a network could be had twice in the hour before midnight: the pseudonym was of the day of the writing | patch | Of the day of the row |
| 9 | 26 mutants survived, or fell to the two unsteady tests alone | patch | Each has a test that kills it. The `LIMIT` of the page query did nothing the loop does not do, and is gone |
| 10 | Not tested: a clock that steps back, midnight, a peer that leaves during the judging, a kill and a full disk between the judging and the record | patch | A test for each |

Found while the tiers ran:

- `tabellarius-spam` did not build by itself: it used `select!` without the `macros` feature, which the tests turn on for the whole workspace.
- The `host` run compared messages by their number, and read them while copies were still to be made. Copies are made side by side, so the reader's and the server's numbers could differ: the same five records written out twelve times had another order once. The harness waits for the copies now.

The review's measurements of the copies beside a burst and of the search of a full log are not among the tests: they compare builds.
