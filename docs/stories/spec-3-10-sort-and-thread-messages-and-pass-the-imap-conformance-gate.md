---
title: 'Story 3.10: Sort and thread messages, and pass the IMAP conformance gate'
type: 'feature'
created: '2026-12-24'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-3-context.md'
  - '{project-root}/docs/stories/spec-3-9-search-mail-through-the-full-text-index.md'
  - '{project-root}/docs/stories/spec-3-6-browse-mailboxes-and-read-messages-in-thunderbird.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** A client that wants a sorted list or conversations has to fetch every header and work them out itself. And nothing yet proves that the whole of the IMAP server is what other clients expect.

**Approach:** `search` sorts and threads what a query finds, under the cost rules of a search. `imap` speaks SORT and THREAD (RFC 5256). The nightly runs all of imaptest against the server. The criteria of story 3.10 in `docs/prd/epics.md` apply. Pass A is `search`, pass B is `imap` and the gate, last of the epic.

## Boundaries & Constraints

**Always:**
- **One search.** SORT and THREAD take a `Query`, a turn, the deadline and the memory of a search (story 3.9). What the keys take is counted before they are read, and past a limit the answer is `NO [LIMIT]`. A sort by any key of a Mailbox of the reference size, 50,000 messages, fits.
- **Keys** come from the database, never from a blob. `ARRIVAL` is the date received. `DATE` is the date sent, in UTC, or the date received when there is none that can be read. `SIZE` is in bytes. `SUBJECT` is the stored base subject. `FROM`, `TO` and `CC` are the local part of the first address, empty when there is none. Texts are compared by one folding of case, and by code points. `REVERSE` holds for the key that follows it alone, and equal messages come in the order of the Mailbox, `REVERSE` or not.
- **A key is cut** to a fixed length for the comparison, stated in `types::limits`: a subject of 1 MB orders nothing better than its start.
- **Conversations** are the stored ones (AD-7): two messages are in one thread of the answer if and only if they are in one stored Conversation. They do not change without a change of the mail.
- **Inside a Conversation** a message is below the nearest one that its `In-Reply-To` leads to, by way of messages of the Conversation that are not in the answer when there are some. One that leads to none is at the top of its Conversation, and several at the top share a parent that is not there, as RFC 5256 writes it. Messages at one level, and Conversations by their first message, are in the order of the date sent, then of the Mailbox. Messages that answer one another in a circle all appear, once each.
- **Depth.** Nothing recurses on what mail says: a Conversation of 50,000 answers in a row is answered within the limits.
- **Advertised** are `SORT` and `THREAD=REFERENCES`, and by the end of the story every extension of FR-53. A capability is advertised if and only if its command works.
- **The gate.** Every scripted test of imaptest runs each night, and the stress runs of S5. A test that is skipped for a capability the server does not have is listed with that reason, a failure that comes from shared flags (FR-54) or from stored Conversations with its own. Anything else fails the night, and so does an entry of the list that no longer happens.

**Never:**
- `THREAD=ORDEREDSUBJECT`, `ESORT`, `CONTEXT`, a thread recomputed at read time; a new table; a new dependency; a client run by a person.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| No match | `SORT (DATE) UTF-8 SEEN`, nothing read | `* SORT`, empty | N/A |
| Several keys | `(REVERSE DATE SUBJECT)` | newest first, then by subject | N/A |
| `Re:` and `Fwd:` | same base subject | equal | N/A |
| Unknown charset | `KOI8-R` | N/A | `NO [BADCHARSET (US-ASCII UTF-8)]` |
| Unknown algorithm | `THREAD ORDEREDSUBJECT` | N/A | `BAD` |
| Missing parent | answer to a message never received | top of its Conversation | N/A |
| Parent filtered out | A, B answers A, C answers B, the query finds A and C | `(1 3)` | N/A |
| Two at the top | same Conversation, no parent there | `((1)(2))` | N/A |
| Circle | A answers B, B answers A | both, once | N/A |
| A message removed by another session while sorting | any | not in the answer, or at its number as the session still knows it | N/A |
| Too large | over a limit | N/A | `NO [LIMIT]`, the connection usable at once |

</frozen-after-approval>

## Code Map

- `crates/search/src/search.rs` `Search::find`: turn, deadline, memory, the statement that can be stopped
- `crates/store/src/message.rs` `MessageDetails`, in the column `details` of `messages`: subject, dates, addresses, `in_reply_to`; `messages.thread_id`, `header_message_id`, `base_subject`
- `crates/imap/src/connection/` the answer of SEARCH (3.9 pass B) and the numbers of a view
- `spikes/s5-imap/VERDICT.md`, `imaptest/classification.tsv`: how imaptest is built and run, its own stall, the divergences of shared flags
- `tests/e2e/`, `.github/workflows/nightly.yml` the imaptest job that story 3.6 begins

## Tasks & Acceptance

**Execution, pass A (after pass A of 3.9):**
- [x] `crates/types` -- limits: length of a key, memory of a sorted message
- [x] `crates/search` -- `sort` and `thread` over a query; property tests against a simple model that sorts and threads the same messages without SQL
- [x] `latency` tier -- a sort by subject and the threads of 50,000 messages, measured and within the deadline of a search with room

**Execution, pass B (after 3.7, 3.8 and 3.9):**
- [x] `crates/imap` -- `SORT`, `UID SORT`, `THREAD`, `UID THREAD`, their fuzz seeds; a test that derives the list of FR-53 from the capabilities
- [x] nightly -- every scripted test and stress run of imaptest, the list of divergences with their reasons, a check of the list both ways
- [x] `spikes/s5-imap` -- removed once nothing is read from it, with what `docs` says of it
- [x] `docs/testing.md`, `docs/operations`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given a Mailbox that nothing changes, when THREAD is sent twice, then the answers are the same
- Given a session that sorts at the limit, when another account searches, then it is not refused for it

## Implementation Notes

Of pass B, `crates/imap`:

- `SORT` and `THREAD` are read by `src/arrangement.rs` and answered by `src/connection/arrangement.rs`. The search in them is read, prepared, waited for and refused by the code of `SEARCH`: the same criteria, limits, places and answers.
- Advertised: `SORT` and `THREAD=REFERENCES`. Neither `ESORT` nor `SORT=DISPLAY`, which FR-53 does not name; `DISPLAYFROM` and `ORDEREDSUBJECT` are `BAD`. The charset is an argument of both, so it is taken once `UTF8=ACCEPT` is enabled, where `SEARCH` refuses one.
- `$` may be named in the criteria. Neither command changes what it stands for: only a `SEARCH` with `RETURN (SAVE)` does.
- `Search::thread` takes the last UID the client was told of, and looks at a later message as at one that was not found. A range added to the query (the first plan) would have refused a search of exactly 64 conditions, which `SEARCH` takes.
- `Search::sort` takes that UID too: what came since is not read, and the room it was found in is given back.
- `Search::sort` and `Search::thread` give the memory they took with the answer, as one value (`Held`). The session keeps it until it has the places of the answer: at no moment is an answer counted nowhere.
- An answer is held whole while its client reads, in as few bytes as the numbers of the Mailbox take. For the 50,000 messages of the largest one of the reference, `SORT` has two bytes a message, 100 KB, and `THREAD` three, 150 KB, whose parentheses go in the high bits, apart for the few messages that end 63 lists or more. It is in the room of the long commands that NFR-2 counts already. Above 256 KB, some 87,000 messages, it is refused with `NO [LIMIT]`; for `THREAD` in a Mailbox of more than 262,143, above 65,000.
- An order searches first, and takes the places its answer needs if they are free: one of 8 KB needs none, 4,096 messages of that Mailbox for `SORT` and 2,730 for `THREAD`. If they are not, it gives back the places and the memory of the search, waits for the places with nothing held, and searches again: three times at most, and for a minute in all. A search never waits for a place while it holds what others search with. The orders of one account are searched for one at a time, a turn that is waited for within that minute: together they would pass the two seconds a search has, and be refused.
- Beside the uploads of the same account, which have a place each and are two at most, the largest Mailbox of the reference is sorted. Its Conversations take three of the four places: they are told beside one upload, and wait for one of two to end. In two places there are 21 bits a message, 16 of them for its number: too few for the parentheses without a second pass over the answer.
- The orders of all the accounts have 12 of the 32 places together (`IMAP_ORDERS_PLACES_MAX`), the uploads 16: four are left at least. Clients that ask and do not read may take those 12, and then a long order of another account waits for them, and is refused after a minute; its short orders, its other commands and its uploads go on. An order that waits is the first in the line of its own account, whose other long commands wait behind it.
- With `MODSEQ` among its keys, a `SORT` that finds something ends with the highest MODSEQ of what it tells, `* SORT 2 84 882 (MODSEQ 917162500)` (RFC 7162, section 3.1.9). It is read in the same snapshot as the order. `THREAD` tells nothing more: the same section leaves its answer as RFC 5256 has it. Both make the session aware of the MODSEQs, as `SEARCH` does, though the list of RFC 7162 (section 3.1) names `SEARCH` alone: a client that writes this key knows them.
- `IMAP4rev2` changes the answer to `SEARCH` and nothing of these two: RFC 9051 does not name them, and they stay as RFC 5256 has them. Their charset has to be named there too.
- The list of FR-53 is read from the PRD by `tests/capabilities.rs`: all of it is offered.

Of the gate:

- `divergences.tsv` names each command that fails, with the message and the answer it got, each script skipped for a capability, and the errors of the runs of several clients, each with its reason; it is compared with what happens, both ways. The scripts say the same at each run, so the numbers are kept as they are: another wrong answer to a command that is known to fail fails the night.
- Two complaints of the clients that chance decides are not in the list, which would fail it on other nights. imaptest searches for the inside of words of the bodies it read: `words.patch` of story 3.9 has it look for the start of a word. It expects a `STORE` that takes a keyword away to name it, even where no message ever had it: that complaint is taken out by the record of what was sent, and one for a keyword that is added is not.
- Each script has an account of its own. In one account for all, a message that a script removed was still in Trash, and one of a later script with the same identifiers joined its Conversation: what `THREAD` answered followed the order of the scripts.
- The runs of the spike on IMAP are here: `checkpoints`, `shared-inbox` and `shared-archive`, beside `clients`, which had begun with story 3.6, and `qresync` of story 3.8. They sort and thread too, and at a checkpoint every client has to be told the same Conversations.
- imaptest 2.4.5 crashes at times in a run with checkpoints whose Mailbox has messages when it begins (`client_dirty_all_flags` counts the messages it was told of, and looks for them among those it has read). That run begins with an empty Mailbox.
- What the scripts of `THREAD` expect otherwise, all of it decided above: Conversations are the stored ones, so none is made of the subject alone (`thread3`, `thread4`), nor for a message that never came (`thread6`), and one stays whole when its first message goes (`thread5`). A message is below the one its `In-Reply-To` names: those that have `References` alone are side by side (`thread`, `thread7`, `thread8`).
- Of `SORT`: signs as `_` come before the letters, since texts are compared in small letters, where RFC 5051 has capitals; and a group is sorted by the first address in it, where RFC 5256 has the name of the group.

Of pass A:

- The keys are taken from the memory of the deliveries, as a search of a text does, and not from the 4 MiB of SQLite, where 50,000 messages leave no room for a text. A text is cut to 128 bytes: by all seven keys at once 50,000 messages then take 28.6 MB of the 41.9 MB a search may take. One sort leaves as much to the search of another account. Conversations take 88 bytes a message, 5 MB.
- A sort in a large Mailbox takes several places while it searches, as a search does, and keeps one while it reads the keys: the memory of the messages it found is counted with them.
- Two readings of the database: the messages, then their keys, since what these take has to be counted in between. A message destroyed in between is left out, and one that comes in between is not looked at.
- Dates are compared to the second, `ARRIVAL` included: it is what a client is shown, and what it finds equal has to be in the order of the Mailbox.
- Decided in review: a message has one parent, the first identifier of `In-Reply-To` that names another message of the Conversation, found or not, as RFC 5256 has it. That one is what it replies to; the others are guesses, and none is tried when the first leads to no message that was found. Of several messages with one identifier, one that was found is preferred, then the oldest. The way through messages that were not found goes through every Mailbox of the account.
- Local parts are compared without the quotes an envelope may put around them. Case is folded letter by letter, and the two small sigmas are one, as in the index; the headers read from the bytes of a message follow the same rule now, where a capital sigma at the end of a searched text missed a word that goes on.
- Of messages that answer one another in a circle, the first by date is at the top.
- Identifiers are held as keyed hashes of 64 bits. Two that differ and have the same hash would put a message below the wrong one of its own Conversation, once in ten billion answers of 50,000 messages.
- Between two statements nothing looks at the stop: the sort of the places in memory runs to its end, which is tens of milliseconds for 50,000 messages.
- The rows of the `latency` tier had no address, preview or part, and the database without its index was 35 MB. With rows as a delivery writes them for a short message it is 87 MB, and the worst first search of story 3.9 ("unseen, since, two words") passes the 300 ms of disk work that the tier allowed: it reads most of that table. The tier now adds the disk work and the time of the processor, measured on a first access to files the system holds, and prints the sum beside the 500 ms of NFR-6, for each search and each sort. What fails it are limits for each part: a tight one for the disk work, which is the same on any machine, and one with room for a slower machine for the time of the processor. An index left out fails the first, and work that takes three times as long the second.
- What a first sort reads is the whole table of the messages, in its order already, so an index that covers the keys would not make it wait less. The table lies in some 3,700 runs among the pages of the log and others. Blocks of 512 KiB instead of 64 for that reading alone would take 70 to 90 ms off its disk work; for the searches they would add to it. The store has one size of block for every reading, so this is left as it is.
- A first sort holds NFR-6 on that measure: 299 ms of disk work by any key but `ARRIVAL` (86 ms), 321 ms for the Conversations, and up to 156 ms at the median to open the account and work it out: 474 ms at most. The figures are in `docs/testing.md`.

## Spec Change Log

## Review Triage Log

Pass A, independent review of 2026-12-24. No message lost, doubled or misplaced, no deadlock and no quadratic path was found.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | Four guarantees on the memory, the turn and the places of an ordering had no test that fails without them | patch | Added, with a sort and a thread at the limit while another account searches |
| 2 | A quoted local part was sorted by its quote | patch | Sorted as its holder writes it |
| 3 | A second identifier of `In-Reply-To` is not tried when the first names a message that was not found | reject | The first is the message that is answered, the others are guesses |
| 4 | A capital sigma was folded in two ways | patch | One way, in `HEADER` searches too |
| 5 | The `latency` tier understated a first ordering, and its limit left slower machines no room | patch | The time of a first access; a tight limit for the disk, one with room for the processor |

Pass B, independent review of 2026-12-24.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | High. The places were taken before the search, for all the messages shown: with one upload under way in the account, any order in a Mailbox of 50,000 messages waited a minute and was refused | patch | The search comes first, and the answer takes the places it needs; two and three bytes a message, where there were four |
| 2 | High. The gate compared the names of the scripts alone, so a known fault hid any other in the same script | patch | One line for each command that fails, with its answer; the status of imaptest too. The 45 commands were looked at one by one: each comes from a decision |
| 3 | Medium. The messages a client does not know were left out of a sorted answer and their room was kept, counted nowhere | patch | They are not sorted, and the room is given back before the memory is counted |
| 4 | Medium. The orders of eight accounts that do not read took every place, against what the notes said | patch | A common share of 12 places of 32; the notes say what is left |
| 5 | Low. `SORT` and `THREAD` never ended the selection of a Mailbox that was deleted | patch | As for `SEARCH` |
| 6 | Low. The usage text of the end-to-end harness was out of date | patch | Rewritten |
| 7 | Guarantees without a test that fails without them: how many places are given back, the memory held with the answer, the end of a session whose order waits, the places of what is asked for | patch | A test for each, that looks for the first byte and not for a whole answer. The memory and the answer are one value, and the parentheses are written one at a time: what could be wrong there is gone |

Of pass A, one more: a test of the upkeep of the index that failed once in a while, found on the way, wrote a blob in place while it was read. It puts a whole file there now.

## Design Notes

RFC 5256 builds the threads of REFERENCES from the `References` of the messages at each call. Here the choice was made when each message came (AD-7), and `References` had its part in it. The stored row does not keep that header, so the shape inside a Conversation comes from `In-Reply-To`, which names the direct parent and is what clients set. A message that has `References` alone is at the top of its Conversation rather than below its parent.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `fuzz`, `latency` -- expected: exit 0
- `sh tests/e2e/run.sh smoke`, nightly imaptest (pass B) -- expected: exit 0
