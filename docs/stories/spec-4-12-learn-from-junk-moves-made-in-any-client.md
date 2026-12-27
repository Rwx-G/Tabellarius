---
title: 'Story 4.12: Learn from Junk moves made in any client'
type: 'feature'
created: '2026-12-25'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/docs/stories/spec-4-11-classify-with-per-account-statistics-and-a-server-wide-suppl.md'
  - '{project-root}/.claude/rules/rust.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** `train` has no caller. A User who corrects the filter changes nothing.

**Approach:** A learner in `spam` reads the op log of each account. A pure function turns ops into the last word of the User on each message. That word trains the account, demotes or restores a Known correspondent, and votes on a proved sender. Once a day the learner also takes mail the User kept as wanted, and obvious spam that nobody took out of Junk as spam (owner, 2026-12-25). The criteria of story 4.12 apply, as read under Design Notes.

## The word of the User

Only ops with `origin = User` count, whatever the client.

| Op | Word |
|---|---|
| COPY, MOVE or APPEND into Junk, from anywhere but Junk | spam |
| COPY or MOVE from Junk to a Mailbox that is neither Junk nor Trash, nor below Trash | wanted |
| COPY or MOVE from Junk to Trash or below; to a Mailbox that is gone since | none |
| Out of Junk by EXPUNGE, or marked `\Deleted` there, while still elsewhere | taken back |
| The same, and the message is nowhere else | none |
| `$Junk`, `$NotJunk` alone | none, counted |

- *Elsewhere* is a membership outside of Junk and Trash that is not marked `\Deleted`. Clients that copy to Junk leave the original marked for days: emptying Junk must not turn that spam into anything else.
- *Taken back* forgets a spam label the User gave, and leaves any other. It is what the undo of Thunderbird does.
- The last word wins. The same word again changes nothing.

## Boundaries & Constraints

**Always:**
- **The op says enough.** `RemoveMessages` tells a message that stays elsewhere from one whose other memberships are all in Trash, in Junk or marked: one more `Fate`, last in its enum, so that logs written before are read as they are.
- **Learner.** Consumer `spam-learner`, from each `account.db` into that database and `global.db`. It passes over the ops of `spam` and `pim`, but for `RecordExample` with the source `Kept`, which its half in `global.db` reads for votes.
- **When.** A commit with an op of the table above puts the account in a set, in memory. Its turn comes 5 s after the last one, 60 s after the first at most. A delivery wakes nobody. A daily pass visits every account, one at a time, and once after a start: what a restart lost is found then.
- **A turn** reads one page of the log (1 MiB, 1,000 entries), keeps the last word on each message, and writes batches of 50 examples. The watermark goes with the last batch of a page: the ones before it change nothing when they are done again.
- **One account at a time** for the server, one page each in turn. After each batch the learner rests as long as the batch took. It reads one message at a time, with memory borrowed as the layers do, and gives way to them.
- **Mass moves.** Every message has its word for the metric (4.13). Of one label, the newest 500 a day train: one mistake never replaces all that an account learned.
- **Client.** A batch has the `Actor` and the `client` of the ops it comes from, so the log says which client taught what. No table has it.
- **A message destroyed before its turn** is neither learned nor voted on, and counted.
- **Examples** come from the stored message, with the `Facts` and the proof of its verdict. Without a verdict: from the text alone, and no vote. `learned_at` is the date of the act. `train` takes `now` as well, the time of the turn: age decides what leaves a full label (4.11).
- **`is_outdated`** has the learner read and plan again.
- **Known correspondents.** *Spam* demotes the author, when the verdict says aligned, with `PimOp::demote`. *Wanted* and *taken back* give the status back by a new op, `RestoreAddress`, which vouches for an address that a book has and adds none. The latest act counts, by its position in the log.
- No address, subject, word or client name in a log line, a metric or a `Debug` form.
- Every limit is in `types::limits`.

**Kept mail:**
- **A message is looked at** by the daily pass, never at the act itself:
  - 7 days after it was received: *answered* (`\Answered`), *flagged* (`\Flagged`), or *filed*: read, and in a Mailbox of the User, one without a role, not below Trash, whose name is not one clients give to spam.
  - 30 days after: *read* (`\Seen`), and still in the Inbox, Archive or such a Mailbox.
- **It must have** a verdict that says Inbox, a place that is not marked `\Deleted`, no place in Junk or Trash, and no example yet. Mail that was sent, appended or imported has no verdict, so it never counts.
- **Reading is a weak sign,** so *read* alone counts only when the score was under half of the Junk threshold, and the User made a Junk move in the last 180 days. Whoever never sorts teaches nothing by reading.
- **All examples are equal** in the statistics. The strength of an act decides its age, and its turn: answered, flagged, filed, read, the newest first.
- **Bounds:** 20 a day; 400 `Kept` examples (`SPAM_EXAMPLES_SURE`), 200 of them for *read* alone, the oldest leaving for a new one; 10 with the same author, 40 with the same domain unless anybody can have an address there (`content::is_mail_of_anybody`). The count of the author's token gives the last two.
- **A later word** relabels: a move to Junk has the last word at any time.
- The days looked at are op-logged, in the batch that trains. The first pass of an account goes back 30 days more, no further.

**Obvious spam:** the same daily pass looks at a message 30 days after it was received, and trains it as spam with a source of its own, `Obvious`, when all of this holds:
- The verdict says Junk, with 10 points or more. The points of `statistics` and `votes`, above or below zero, are left out of that sum. A verdict that had no room for all its signals does not count.
- The message is in Junk and nowhere else, and is no example yet.
- Nothing says it was wanted: not `\Answered`, not `\Flagged`, not `$NotJunk`.
- Its author was no Known correspondent at delivery, whatever the proof, and is none now. When the books cannot be read, it waits for the next pass.
- When the author was proved, the account has no wanted example of that address or domain. Where `content::is_mail_of_anybody` says so, the address alone counts.
- **Bounds:** 20 a day, 10 with the same author, 400 in all of the 1,000 of the label, the oldest leaving for a new one.
- **The User comes first, while their word is recent.** `train` decides what leaves a full label (4.11). `Obvious` never takes the place of a word of the User. `Kept` takes that of one older than 395 days (`SPAM_EXAMPLES_OLD_AFTER`). The latest 200 examples of a label (`SPAM_EXAMPLES_RECENT`), `Obvious` apart, always stay, so a recent `Kept` one can also push out the oldest word of the User beyond them. The bounds of each source above are those of this story, checked before `train`.
- A later move out of Junk relabels it as wanted, at any time. It is no word of the User: no vote, no text of spam, no demotion, no row of the metric.
- **Before any purge.** The server purges no Junk today. One that comes later takes a message only once the pass has gone past its day: the date the pass has reached is the limit, not the clock. A pass that fails holds the purge back.

**Votes:**
- **Table `spam_votes`,** op-logged, `global.db`: account, message, kind (address, domain, text), key, label, date. A key is 16 bytes of an HMAC under a label of its own; that of a text has its fuzzy hash before them. 2,000 messages for an account, 20 for one sender, 180 days.
- **Only a proved author** gets a vote on address or domain. A forged message must not cost the one it names. A text needs no proof: a vote on it is none on its author.
- **No vote on a domain where anybody can have an address:** `content::is_mail_of_anybody` (4.11), the one list of them.
- **Who agrees.** An account speaks against a sender when more of its messages are spam than wanted; for it, when one at least is wanted and not fewer. Kept mail votes for.
- **Account layer `votes`.** Account layers never refuse, whatever they find (FR-27). The highest line counts alone:

| Votes against | Points |
|---|---|
| Own: 2 messages of this address, none wanted since | 6: Junk |
| Own: 1 message of this address | 3 |
| Own: 3 messages of 2 addresses of this domain, none wanted | 3 |
| Others: the text is on the list by their votes (below) | 3 |
| Others: enough accounts, and more than twice those for it, on the address | 2 |
| The same on the domain | 1 |

- **What others said is an ordinary sign** (corrected 2026-12-26). People junk newsletters that others read. So the three lines of the others count within the 4.49 points that all ordinary signs share with learned words (`MOST_OF_ALL` in `crates/spam/src/ordinary.rs`, 4.8 and 4.11), not beside them. They have what the client, the files, the content and the words left, so `votes` runs in a round after `statistics`. With a missing proof of the author that is 5.99 points at most, below Junk. When not every signal of the layers before is known, nothing is left. Both layers give all their points, then say in `ordinary-capped` what is taken off.
- **Words that may decide** (20 known pairs, 4.11) are named `known-learned-spam`. They are outside of the bound and take nothing of it from the votes.
- **For 4.10:** its doubts are of the same bound, whether the author is proved or not. One that a server layer finds counts in `OrdinarySigns::points`, one that an account layer finds in `ordinary::left`.
- **No ordinary signs:** what the account itself moved to Junk, which has all its points; refused or listed files; what blocklists say; a deceit; a text the Operator listed; words that may decide. A message with one of those can reach Junk with the votes of others on top.
- *Enough* is 1 other account on a Personal install, 2 on an Organization (setting of 4.4). Votes for a sender never take points away.

**Texts of spam (4.8):** a vote *text* has the hash of the verdict, and the keyed domain of the author, as registered: names below one domain are one. The learner lists a hash when texts near it are spam in 2 messages at least, from 2 author domains, in *enough* accounts, and wanted in none. It takes the hash off as soon as that is no longer so, or when nobody called it spam for 90 days. Rows of Users have a mark, 1,024 places beside those of the Operator, and never touch these. The layer `votes` reads them, so they neither refuse a message nor make spam obvious. The list is counted from the votes, never from what it was: a turn counts for the texts near which it changed a vote, and all are counted at the start and once a day, so a kill in between loses nothing. One that the Operator takes off stays off, with the texts near it, for as long as it would have been on.

**Undoing harm:** `tabellarius admin spam forget ACCOUNT`, audited, asks first: every example and vote of the account goes, and what came or was done before is not learned again. `--obvious` forgets the examples of that source alone. The address books stay.

**Never:**
- Training from a score but for obvious spam; from a rule, an import (6.5 has its own op) or a move by the server; a vote on a client network; a table of clients; a new dependency; a message sent to anyone.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| MOVE to Junk | any | spam, once | N/A |
| COPY to Junk; `\Deleted` and EXPUNGE in the Inbox 3 h later, other session | any | spam at the copy, nothing after | N/A |
| COPY to Junk, Inbox marked; Junk emptied | no EXPUNGE of the Inbox | still spam | N/A |
| Undo in Thunderbird | mark off in the Inbox, on in Junk | taken back | N/A |
| Moved in, out, in within 5 s | any | one example, spam | N/A |
| Junk to Trash; Junk emptied; purge by the server | any | nothing | N/A |
| 10,000 moved to Junk | mail arriving | 500 learned, deliveries at their rate | rest counted |
| Kill between two batches, or the two stores | any | same end state | done again |
| Friend junked by mistake, moved back | aligned | known again | N/A |
| Bank forged, junked | not aligned | text learned, no vote, no demotion | N/A |
| 5 accounts junk a newsletter 3 others keep | Organization | no points from others | N/A |
| Score 11, of which 2 from `statistics` | 30 days in Junk | not learned | N/A |
| Score 12 without them, flagged; or copied to a Mailbox | 30 days | not learned | N/A |
| Obvious, learned, then moved to the Inbox | day 45 | wanted; one false positive in the metric | N/A |
| Server stopped from day 29 to 33 | obvious | learned at the next pass | N/A |
| Attacker sends 100 harmless messages, all read | then spam | 10 examples at most; first move relabels its own | N/A |

</frozen-after-approval>

## Code Map

- `crates/store/src/consumers.rs` watermarks; `remove_messages.rs:46` `Fate`, `:454` `LEAVING`; `transfer_messages.rs`, `change_flags.rs`: payloads are private, so `store` gives a view of what an op moved
- `crates/store/src/writer.rs`, `account_events.rs`: a commit tells subscribers of one account; the set of the learner needs all
- `crates/store/src/retention.rs:174` raises `ConsumerLagging`; `crates/store/src/verdicts.rs` reads by id
- `crates/spam/src/statistics/examples.rs` `train`, `untrain`, `Source`; `tokens.rs` the tokens of the author; `record.rs` `VerdictRecord`; `texts.rs` (4.8)
- `crates/pim/src/family.rs:138` `demote`; `crates/tabellarius/src/maintenance.rs:101` `DailyPass`

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- limits, consumer id, names clients give to Junk
- [x] `crates/store` -- the new fate; the view of an op; the set of accounts with a User op; pages of the log by bytes; a verdict by id
- [x] `crates/spam/src/learning/` -- `word` (pure), `learner`, `kept`, `obvious` (its rule pure), `votes`, layer `votes`; ops of votes, their prune, the days looked at
- [x] `crates/spam/src/texts.rs`, `learning/voted.rs` -- rows of Users
- [x] `crates/pim` -- `RestoreAddress`
- [x] `crates/admin`, `crates/audit`, `crates/tabellarius` -- the learner in service, `spam forget`, metrics (learned by label and source, gone before, over the bound, keyword changes)
- [x] golden fixtures, `registered-ids.txt`, replay generator, lifecycle entries with their residue, kill loop between the stores
- [x] `docs/operations/spam-learning.md` -- what teaches the filter, what does not, client filters that move mail on their own, how to undo; threat model; spine AD-4; the criteria of the epics as read below; PRD NFR-23; `docs/testing.md`; `CHANGELOG.md`

**Acceptance Criteria:**
- Given random sequences of every op, two sessions and any split into turns, when they are learned with kills and replays, then examples, votes and status equal those of a model that reads the whole log at once, with the same `now`
- Given the commands of each kind of client of the matrix over a real IMAP socket, then the word is that of the table
- Given each `Origin` but `User`, then nothing is learned
- Given a kill between the commits of the two stores, then only the missing half runs (nightly)
- Given 10,000 messages moved to Junk during the throughput tier, then deliveries keep the rate of NFR-4, and the learner ends within the time the test records
- Given the votes of one account alone, on an Organization, then no other account gets a point against anyone, and no text is listed
- Given every vote and example an attacker's account can write, then no message to another account is refused, and none reaches Junk by them alone, nor beside ordinary signs and a missing proof: a newsletter with 4 points of such signs that one other User of a `personal` server junked stays in the Inbox
- Given any verdict, when the points of `statistics` and `votes` in it change, then whether it is obvious does not
- Given each condition of obvious spam, when it alone fails, then the message is not learned
- Given both labels full of words of the User, when obvious mail comes, then none of those words leaves; when kept mail comes, then only those older than 395 days leave, or the oldest beyond the latest 200 of the label
- Given obvious spam in every account, then votes, texts of spam and metric are as without it
- Given a deleted account, then its votes go by the registered hook, and the texts only it supported leave the list
- Given a log that holds a learned move, then no line, metric or row of `global.db` has an address, a subject or a client name

## Design Notes

**Why kept mail.** A good filter files little wrong, so moves out of Junk are a few a year. The statistics need 200 wanted examples to stand alone and 400 for full weight: an account that imported nothing would never have them.

**What is seen today.** `\Answered`, `\Flagged` and `\Seen` are set by the client over IMAP, and the Mailbox is in the store. The copy of an answer in Sent, by APPEND, names what it answers in `In-Reply-To`, but adds nothing to `\Answered`, and a client that sends without either is not seen. Epic 5 brings submission: 8 can take the answer itself as the act. The Webmail sets the same keywords. A vacation reply of the server (epic 9) sets no `\Answered`, and a rule that files a message counts as *read*, not *filed*.

**What can go wrong with it.**
- *Spam read and left there:* below half of the threshold it becomes one wanted example in 400, until it is moved.
- *All marked as read:* the same, 20 a day at most.
- *An answer sent by a client on its own* may set `\Answered`: the bound for each author holds it.
- *A forwarder nobody reads:* no `\Seen`, nothing.
- *Harmless mail for weeks:* 10 examples. Points below zero need the proved domain of that author (4.11), so they serve no other sender.
- *A stolen client* can teach anything to its own account. Others get 3 points from it at most, within the bound of ordinary signs, and `spam forget` cleans up.

**Clients.** RFC 6851 defines MOVE as COPY, `\Deleted` and EXPUNGE done at once, so each form is taken for itself, not by the name of the client. The undo of Thunderbird was read in its source: it takes `\Deleted` off the original and puts it on the copy, or copies back when the original is gone. How Outlook, Apple Mail and K-9 move is not verified here; the table covers every order of those commands. A client filter that moves mail to Junk on its own cannot be told from a hand: the guide says to turn it off.

**Two messages for 6 points.** UJ-3 promises that the next similar message goes to Junk, and the statistics have less than a point below 200 examples. It is one proved address, in one account, and one move back ends it.

**Why obvious spam.** At one missed message a week, 200 examples from the User take four years without the import (6.5).

**The loop, and what holds it.** A filter that teaches itself can learn its own errors: an honest sender on a blocklist, say, whose mail nobody looks for in Junk.
- *It cannot feed itself:* the points it gains by learning, in this account or through the others, are left out of the sum that lets it learn. The 10 points come from the other layers each time.
- *What is left:* an error of those layers is learned, and the statistics then add up to 4.9 points to mail that is like it. That can take a message from 1.1 points to Junk, where only the User finds it.
- *What bounds it:* 400 examples, 10 of an author, never one the account knows or wants. Below 200 wanted examples the layer has less than a point. One move out of Junk relabels the example, and brings a wanted one of that author, after which no proved mail of theirs is obvious.
- *What does not:* an account whose User never opens Junk. The metric cannot show it either, so the guide asks for a look at Junk, as SM-4 does each week.
- The averages of the server (4.11) leave out examples of this kind: what a filter judged alone teaches no other account.

**30 days.** Some clients empty Junk on their own, perhaps sooner: what they destroy is not learned, and nothing else is lost.

**Privacy.** `global.db` says, for 180 days, that an account judged a hashed sender, and a text by its fuzzy hash. Whoever holds the server key can test a guess on the sender, and whoever reads the table and has the text can tell who got it. The log of an account names the client until it is truncated.

**Criteria read otherwise than written:**
- *Wanted once it has left Junk:* at the COPY out. Clients that only mark leave it in Junk for days.
- *An EXPUNGE from Junk of a message that is elsewhere trains as not spam:* it takes back only. Nobody said it was wanted.
- *Watermark in the transaction of its effects:* in that of the last. One op may name 1,000 messages, a batch 50.
- *Votes on the client network:* none. A network of a large host or provider would pay for its neighbours, blocklists do this better, and no client address is kept.
- *Reputation is server-wide:* it is given to each copy, so that it never refuses.
- *Every training event records the client; keyword changes are recorded:* by the log, which has both.
- *An alert for a learner behind:* exists since 1.14; this story tests it.

**What the review changed (2026-12-26).** Where these lines and the frozen part differ, these hold.
- *The op says enough:* each op of a move carries where the message is to be seen after it, in Junk and where mail is kept (`Whereabouts`), with the kinds of the Mailboxes as they were at that place of the log. So the same log gives the same words after a rename, and to both databases. This replaces the one more `Fate`. Six ops have a second version of their payload; the first says no move, so what was moved before the update teaches nothing.
- *Words* (`word.rs`): a message that is to be seen where mail is kept and not in Junk is not spam since; one that is in Junk alone is not wanted. Marks that are taken off undo and redo a move, in every order. Each op after which a message is newly to be seen where mail is kept says so, even when Junk has it no longer. An undo takes back what was learned; where nothing was, it teaches only a User who is against the filter by it. So the undo of a move past the bound of a day teaches nothing. The price: whoever had moved a message against the filter and back, then undoes and redoes the second move, has nothing learned of it. Out of Trash, what the User or the filter called spam is wanted. A Mailbox with a name of Junk teaches nothing, and what goes there is wanted no longer.
- *A move has the last word for good:* a kept message and a vote for it bear the date the message was received, not that of the pass, and none of an author the User junked since is taken. In the votes a move counts before anything kept, and leaves last.
- *One move is an ordinary sign.* Until there are two against an author, the one shares the bound of the other ordinary signs, whatever the words say, and so do those against other addresses of the domain. With all its points beside a locked file, or beside a client and words that say nothing, one slip sent honest mail to Junk: 165 of the 350 messages of the test, and all 350 with the file. The line "own votes" of the table above and "no ordinary signs" hold for two moves.
- *Two moves are enough* whatever the words say: what the statistics took off for words in favour is given back by `own-votes-over-words`. One gives back nothing, since it may be a mistake.
- *The clock:* the earlier of the clock and the mark of the store is the time for what is deleted and for the days of the pass, so a clock that was ahead stops nothing. A word has the date of its entry in the log, or one day after the mark when the clock was further ahead than that. So a clock that is behind loses no word. Which votes stay goes by the order of the log and by no date. A pass goes back 400 days at most.
- *A closed account* keeps its votes, which are silent until it is open again (`SilenceVotes`).
- *Forwarded mail:* the bound of ordinary signs counts the points of a proof that failed and that no policy judges. All of them together end at 5.99 points. Words that may decide stay outside. What it costs, measured on 2026-12-26 with the spam of the corpus as such mail, from five clients that no list names: 25 of 140 are in Junk, and 116 would be without it. The others have nothing that an honest letter could not have. What tells them apart is a list, a deceit, enough words of the spam the account knows, or two moves.
- *What the security audit changed (2026-12-27):*
  - Mail that was only kept is no vote on its text: whoever sends a letter could have found out by two copies to themselves whether it was kept. It still votes for its sender.
  - An account that is suspended is silent as one that is closed, from the moment it is.
  - A text that is taken off takes those near it with it at once. An account votes on the latest 256 texts.
  - The list of texts is counted when votes changed, for a tenth of the time at most, and no longer after each account.
  - The examples written for an account in a day are 2,000 at most.
  - A message that cannot be read in 20 s teaches nothing and is not read again, and the learner goes on. When no thread is left, what is moved waits for the next start. Two such messages in one page of an account would take both threads after each start, so that page is given up. An account that cannot be read for a day has an alert.
- *Turns:* a page ends with the op that reaches `SPAM_LEARNER_PAGE_MESSAGES` messages, and the others have their turn. What was read of the log past the page says how many of the day's examples come after it, so a move of 10,000 has the latest 500 written, once.
- *A move is one whoever gives the command:* that a message was only kept is told by the word and not by the actor.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh kills`, `throughput`, `memory`, `cost`, `corpus` -- expected: exit 0
- `sh tests/e2e/run.sh` -- expected: exit 0
