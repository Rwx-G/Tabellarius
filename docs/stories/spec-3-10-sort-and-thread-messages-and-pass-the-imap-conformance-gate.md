---
title: 'Story 3.10: Sort and thread messages, and pass the IMAP conformance gate'
type: 'feature'
created: '2026-12-24'
status: 'ready-for-dev'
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
- [ ] `crates/types` -- limits: length of a key, memory of a sorted message
- [ ] `crates/search` -- `sort` and `thread` over a query; property tests against a simple model that sorts and threads the same messages without SQL
- [ ] `latency` tier -- a sort by subject and the threads of 50,000 messages, measured and within the deadline of a search with room

**Execution, pass B (after 3.7, 3.8 and 3.9):**
- [ ] `crates/imap` -- `SORT`, `UID SORT`, `THREAD`, `UID THREAD`, their fuzz seeds; a test that derives the list of FR-53 from the capabilities
- [ ] nightly -- every scripted test and stress run of imaptest, the list of divergences with their reasons, a check of the list both ways
- [ ] `spikes/s5-imap` -- removed once nothing is read from it, with what `docs` says of it
- [ ] `docs/testing.md`, `docs/operations`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given a Mailbox that nothing changes, when THREAD is sent twice, then the answers are the same
- Given a session that sorts at the limit, when another account searches, then it is not refused for it

## Implementation Notes

## Spec Change Log

## Review Triage Log

## Design Notes

RFC 5256 builds the threads of REFERENCES from the `References` of the messages at each call. Here the choice was made when each message came (AD-7), and `References` had its part in it. The stored row does not keep that header, so the shape inside a Conversation comes from `In-Reply-To`, which names the direct parent and is what clients set. A message that has `References` alone is at the top of its Conversation rather than below its parent.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `fuzz`, `latency` -- expected: exit 0
- `sh tests/e2e/run.sh smoke`, nightly imaptest (pass B) -- expected: exit 0
