---
title: 'Story 3.10: Sort and thread messages, and pass the IMAP conformance gate'
type: 'feature'
created: '2026-12-24'
status: 'in-progress'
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
- [ ] `crates/imap` -- `SORT`, `UID SORT`, `THREAD`, `UID THREAD`, their fuzz seeds; a test that derives the list of FR-53 from the capabilities
- [ ] nightly -- every scripted test and stress run of imaptest, the list of divergences with their reasons, a check of the list both ways
- [ ] `spikes/s5-imap` -- removed once nothing is read from it, with what `docs` says of it
- [ ] `docs/testing.md`, `docs/operations`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given a Mailbox that nothing changes, when THREAD is sent twice, then the answers are the same
- Given a session that sorts at the limit, when another account searches, then it is not refused for it

## Implementation Notes

For pass B, `crates/imap`:

- `Search::sort` gives UIDs in order, `Search::thread` a `Vec<ThreadedMessage>`. Both take what `Search::find` takes, and have its errors: `TooCostly` is `NO [LIMIT]`. The parser turns each criterion into a `SortBy`; a list of any length is fine, since a key that comes again decides nothing.
- A `ThreadedMessage` has the parentheses that open before it and those that close after it. The answer is written by going through the list once; the example in the documentation of the type is the whole of it. No item may be left out while writing, or the parentheses no longer match.
- So a session restricts the query first, to the UIDs it told its client about (`Query::and` with `Query::uids`): a message that came since is then not in the answer, and each UID has a sequence number.
- The memory that is counted is given back when the call returns. The answer is the session's to count, as that of a search: 4 bytes a message for a sort, 12 for Conversations.
- `UID SORT` and `UID THREAD` are the same calls. Charsets and algorithms are checked before them.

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

A test of the upkeep of the index that failed once in a while, found on the way, wrote a blob in place while it was read. It puts a whole file there now.

## Design Notes

RFC 5256 builds the threads of REFERENCES from the `References` of the messages at each call. Here the choice was made when each message came (AD-7), and `References` had its part in it. The stored row does not keep that header, so the shape inside a Conversation comes from `In-Reply-To`, which names the direct parent and is what clients set. A message that has `References` alone is at the top of its Conversation rather than below its parent.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `fuzz`, `latency` -- expected: exit 0
- `sh tests/e2e/run.sh smoke`, nightly imaptest (pass B) -- expected: exit 0
