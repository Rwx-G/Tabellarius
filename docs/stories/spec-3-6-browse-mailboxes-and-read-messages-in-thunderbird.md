---
title: 'Story 3.6: Browse Mailboxes and read messages in Thunderbird'
type: 'feature'
created: '2026-12-23'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-3-context.md'
  - '{project-root}/docs/stories/spec-3-5-connect-over-imap-on-ports-993-and-143-and-sign-in.md'
  - '{project-root}/docs/stories/spec-3-7-flag-copy-move-and-delete-messages-across-mailboxes.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** A client signs in and finds nothing: no Mailbox, no message.

**Approach:** The IMAP session gains the selected state and the commands that read: LIST, LSUB, STATUS, SELECT, EXAMINE, FETCH, their UID forms, QUOTA, and those that manage folders, over the reads and ops of `store` from pass A of story 3.7. The acceptance criteria of story 3.6 in `docs/prd/epics.md` apply, except the checks with real clients, which wait for the public release (owner, 2026-12-23).

## Boundaries & Constraints

**Always:**
- **View.** A session with a Mailbox selected holds its UIDs in order, at `SELECTED_MAILBOX_BYTES_PER_MESSAGE` each, and nothing else for each message. Sequence numbers come from it. It changes only between commands, and what changed is told in untagged responses: `EXISTS` and flags after any command, `EXPUNGE` never after one that RFC 9051 (7.5.1) excludes. Changes are read by modseq from `store`, never by a comparison of the whole Mailbox.
- **Streaming.** A FETCH writes as the client reads. It holds at most one chunk of a blob and one slice of rows, whatever the size of the message and the number asked. No read connection, permit or blob reader is held while the client is waited for longer than one write. A client that stops reading is closed by the deadline of 3.5.
- **Bytes.** `BODY[]` gives the bytes stored. `BODY[...]` with sections and partial ranges, `BINARY[...]` and `BINARY.SIZE[...]` are read from the part positions kept at delivery, or from `mime` under its limits when those are incomplete. A part that cannot be decoded is `NO [UNKNOWN-CTE]`, the other messages of the command are still given.
- **What a message says is data.** ENVELOPE, BODYSTRUCTURE and names are written through the codec or as literals: no byte of a message or of a name can end a line or start a response.
- **`\Seen`** is set by `BODY[...]` without `.PEEK` in a Mailbox selected for writing, by one op a command with origin `User`, and told to the client.
- **LIST** answers `LIST-EXTENDED`, `LIST-STATUS`, `SPECIAL-USE`, `CHILDREN` and `SUBSCRIBED`. A pattern is matched in time bounded by the length of the pattern times that of the name, without backtracking; a command past the cost budget of `types::limits` gets a tagged `NO [LIMIT]`. Only the STATUS items asked for are computed. No `\All` is listed.
- **Names** go out in modified UTF-7, in UTF-8 once the client enabled it, and come in the same way. A name that `store` refuses is a `NO [CANNOT]` with the reason.
- **What the codec lacks** (LIST options, `CREATE ... USE`) is read by a scanner of our own, as 3.5 does, and fuzzed. Dates go through the codec.
- **Capabilities** are advertised from the state of the session, each with a test that uses it. `IMAP4rev2` waits for 3.9, CONDSTORE and QRESYNC for 3.8, UIDPLUS and MOVE for pass B of 3.7. `RECENT` is always 0.
- **An account that is suspended, closed or gone** during a session ends it, once story 3.3 gives the grant; a store that cannot answer is `NO [UNAVAILABLE]`, never an empty Mailbox.
- **Limits** for what one command may ask (items of a FETCH, STATUS items, sets) are in `types::limits`, and the memory of a session stays within the line it has: the margin of NFR-2 is under 860 KB.

**Never:** STORE, COPY, MOVE, EXPUNGE, APPEND (3.7), IDLE and MODSEQ (3.8), SEARCH, SORT, THREAD (3.9, 3.10), quota enforcement (epic 12), a new dependency.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Message removed by another session | FETCH by its number before it is told | the others are given; nothing wrong is given for it | `NO [EXPUNGEISSUED]` or omitted for UID FETCH |
| Mailbox deleted by another session | any command on it | the session leaves the selected state | `NO [NONEXISTENT]`, or `BYE` if it cannot go on |
| Mailbox renamed by another session | selected | stays selected, same UIDs | N/A |
| SELECT of an unknown name | a Mailbox was selected | nothing is selected | `NO [NONEXISTENT]` |
| Partial past the end | `BODY[]<huge.1>` | empty string | N/A |
| Set with unknown UIDs | UID FETCH | those that exist | N/A |
| Sequence number past the end | FETCH | nothing | `BAD` |
| Message cut by the limits of `mime` | BODYSTRUCTURE | a valid structure of what was read | N/A |
| Blob missing or damaged | FETCH of its body | counted and logged | `NO`, session goes on |
| Delete a role Mailbox, or one with children | DELETE | nothing changes | `NO` with its code |
| Quota | GETQUOTAROOT, GETQUOTA | usage and limit; no resource without a limit | SETQUOTA `NO [NOPERM]` |
| Stop during a FETCH | drain | what is under way ends within the deadline, then `BYE` | N/A |

</frozen-after-approval>

## Code Map

- `crates/imap/src/session.rs`, `connection.rs`, `command.rs`, `scanner.rs`, `capability.rs` -- states, writing, reading
- `crates/store/src/mail_reads.rs` `mailboxes`, `mailbox_with_counts`, `memberships`, `changed`, `vanished`, `mail_usage`; `mailbox.rs` the ops; `message.rs` `MessageMetadata`, `MessagePart`; `blobs.rs` the reader
- `crates/mime` traversal under limits
- `spikes/s5-imap/` the prototype, its matrix and its classification of imaptest: read, not copied
- `crates/directory` the quota of an account

## Tasks & Acceptance

**Execution:**
- [x] `crates/types/src/limits.rs` -- limits above
- [x] `crates/store` -- reads missing: pages of messages for FETCH, a blob from an offset, counts by item
- [x] `crates/imap` -- view and its changes; LIST and patterns; STATUS, SELECT, EXAMINE, CLOSE, UNSELECT, NAMESPACE; FETCH and its writer; folders; QUOTA; capabilities
- [x] `crates/tabellarius` -- wiring, events
- [x] `fuzz` -- LIST options, patterns against a slow matcher that is right, sections and partials against the bytes; the session target signs in
- [x] tests -- each row of the matrix; a model of several sessions on one Mailbox, whose clients end up with the state of the store; memory of a FETCH of the largest message with a client that reads slowly
- [x] e2e -- a message sent to port 25 is fetched byte for byte, before and after a restart; UIDs and UIDVALIDITY hold
- [x] nightly -- imaptest from the image of S5, scripts of the commands that exist, each divergence with its reason
- [x] `docs/operations`, `docs/prd/epics.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given 50,000 messages in a Mailbox, when a client selects it and fetches the flags of all, then the memory of the session stays in its line and other sessions of the account are answered meanwhile
- Given a client that reads one byte a second, when it fetches the largest message, then no other session waits for a connection it holds

## Implementation Notes

### Part 1: Mailboxes, lists and the selected state

What the spec left open, and what was chosen:

- **Limits.** The messages of all selected Mailboxes share `IMAP_SELECTED_MESSAGES_MAX`, the line NFR-2 has for them, and one account has a quarter of it. A `SELECT` without room is `NO [LIMIT]`; arrivals without room are told once there is some. The items of a STATUS need no limit: one asked for twice is given once, so the answer is bounded by the items there are.
- **Deleted elsewhere.** `NOOP` and `CHECK` answer `NO [NONEXISTENT]` and leave the selected state. Another command is done, with an untagged `NO [NONEXISTENT]` before its answer, and the next `NOOP` or `CHECK` gets the tagged one.
- **CLOSE** leaves the Mailbox and removes nothing: the messages marked `\Deleted` stay until 3.7 brings the expunge, whose task this is.
- **UNSEEN** is told by `SELECT` when the first unread message is among the first `FIRST_UNSEEN_LOOKED_AT_MAX`.
- **A page of UIDs** went from 1000 to 500 (`MAIL_PAGE_MESSAGES_MAX`), so that it fits in the room of the command it answers.
- **LIST** always gives the children and the use of a Mailbox. A list that runs out of its budget may have given some lines before its `NO [LIMIT]`.
- **CREATE ... USE** is `NO [USEATTR]` for a use that is a role, since each account has that Mailbox; `CREATE-SPECIAL-USE` is not advertised.
- **UNSUBSCRIBE** of a Mailbox that is gone is `OK`: clients send it after `DELETE`.
- **RENAME INBOX** is `NO [CANNOT]`, as `store` refuses it, where RFC 3501 has the messages move.
- **`UTF8=ACCEPT`** is advertised for the names. Its form of `APPEND` comes with `APPEND`, in 3.7.

The memory of a session is measured by `crates/tabellarius/tests/imap_memory.rs`, which has the database of each account read first: the pages SQLite keeps are of the store, not of the session.

Fixed after the first review of this part:

- **LIST** pays `IMAP_LIST_BELOW_COST` for each Mailbox it looks at below another one, so `LSUB` and `RECURSIVEMATCH` reach the limit too.
- **A command that goes on** looks between two of its answers at the cut and at the end of the sign-in. A commit under way is waited for.
- **The memory test** judges apart what is stable: a session at its fullest is from 94,000 to 94,900 bytes of the 98,304 it has, and the Mailbox it selects adds from 176,000 to 204,000 for 50,000 messages, against 220,000: the difference is freed memory of SQLite that the allocator reuses or not.

### Part 2: messages and quota

- **Memory of FETCH.** No session has any for it. Each job takes a place among those all sessions share (`IMAP_READS_BYTES`, 768 KiB, in the sum of NFR-2, of whose margin about 73 KB are left), opens the blob, reads `IMAP_READ_CHUNKS_MAX` of its chunks at most, and gives all of it back before the client is waited for or the next job begins. The places are given in the order they are asked for.
- **Who waits for whom.** A job waits for the share of its account (`IMAP_READ_JOBS_PER_ACCOUNT_MAX`, two), then for a connection to its database, then for its place, so what waits holds nothing the others need. One account therefore has two short jobs at most before those of another one, whatever its sessions ask for. A job may measure several items, within its chunks; a section that is longer goes on where the last job stopped, its length included.
- **What opening the chunk again costs**, for a message of 50,000,000 bytes in a release build: 36 ms in one pass, 506 ms by writes of 8 KiB, 253 ms by 16 KiB, 67 ms by 64 KiB. At 99 MB/s for a client that takes all it is given, no session needs to keep its place.
- **What it holds**, measured by `crates/imap/tests/memory.rs` with the arenas of the shipped server: 19 sessions that read the largest message at once take 196,608 to 221,184 bytes together, and 45,056 at most once their clients stop reading, in that message or in the flags of 50,000. With the arenas glibc gives by default the first figure is 2.1 MB, all of it kept by the arenas of the threads.
- **Parts missing in the row.** A message with more parts than its row takes is read whole again by `delivery`, under its turns, one at a time for the whole server: mail waits for one such message at most. Only the positions of what is asked are found there; the bytes come from the blob, as for any message. For `BODY` and `BODYSTRUCTURE`, the outline of the parts (`IMAP_OUTLINE_MAX_BYTES`, 64 KiB: 32 bytes for each of the 1,000 parts that are read of a message, and each distinct type, encoding and disposition once) is kept for the time of the answer instead of being read again for each write. Two are kept at once, of two accounts, out of `IMAP_READS_BYTES`; the jobs have the other 640 KiB, whatever is kept. A client that takes more than `IMAP_OUTLINE_TIMEOUT` loses its outline, and has the message read once more in its turn.
- **How long a description gets.** `IMAP_DESCRIPTION_MAX_BYTES` is 512 bytes for each of the 1,000 parts that are read of a message. A file with a name given twice and an identifier takes 200 to 300, so no message anybody writes comes near. Past it the parts and the addresses that are left are not told, and what is open is closed: the answer keeps its form.
- **Lengths come first.** A section is read through once before its first byte is given, so that its length is known and nothing of a damaged message is given.
- **What cannot be given.** A blob missing or damaged is `NO [CORRUPTION]`, an unknown encoding `NO [UNKNOWN-CTE]`, a message gone `NO [EXPUNGEISSUED]` by number and nothing by UID: the other messages are given. Too many items, fields or ranges are `NO [LIMIT]`. A number past the end is `BAD`, and is not counted among the bad commands that end a session.
- **An answer that began cannot be taken back.** When a message fails after its first bytes, or the session has to end there, the connection closes without another word: the client would take a `BYE` for the rest of the message. A stop lets the message under way end, then says `BYE`.
- **`\Seen`** goes in one op a command, or one for each 1,000 messages, once they were given. The client is told by the changes that follow any command.
- **EXPUNGE** is withheld after a FETCH, a SEARCH or a STORE by number until another command, also when that one is refused: the client counts on its numbers either way (`Removals`, for 3.7 and 3.9).
- **The scanner reads FETCH**, not the codec, whose form of a set of 64 KiB takes many times its bytes. The fuzz target compares both. The codec takes an empty list of items, which the grammar has not: it is `BAD`.
- **INTERNALDATE** is written by `types::utc::Rfc3501`, which the tests read back with the codec.
- **ENVELOPE** comes from the row when it holds all of it. When it lacks something, has no subject or no date it could read, the header is read from the blob, a piece of 6 KiB at a time, under a place like any other. What is open at the end of a piece is read again from the start of its address. A quoted name or a comment longer than a piece cannot be told from one that is never closed, and is read as that: its commas separate. The row cannot tell an empty subject from none: that would take a second version of it, and few messages have either. An `In-Reply-To` nobody can read is `NIL` when nothing else has the header read.
- **What has no form in the grammar.** A multipart without parts is told as `"text" "plain"` with its lines. `BINARY.SIZE` of a part that is not there is left out, since only a number can say it. An address that is a name alone has it in the third field. A Mailbox called `NIL` is quoted.
- A message inside another one that is encoded is described as a file: its parts have no positions.
- **QUOTA.** An account without a limit has no quota root, since a root needs a resource (RFC 9208): `GETQUOTAROOT` names none, and `GETQUOTA ""` is `NO [NONEXISTENT]`.
- **imaptest.** Of its scripts, 5 pass, 34 need a capability the server does not offer and 33 are in `tests/e2e/imaptest/divergences.tsv`: 29 put their messages in place with `APPEND`, which 3.7 brings, so none of its scripts of FETCH runs before; the other four are choices of the server, each with its reason there. Ten clients at once read a Mailbox whose mail came by port 25 for half a minute, without an error.
- **A new Mailbox is subscribed**, and its subscription goes with it when it is deleted, which two of those four scripts expect otherwise.

Fixed after the second review of this part, with a test each in `crates/imap/tests/abuse.rs` and in `store`:

- **One account stopped the reads of the others.** Every item was read to its end in one job, so nine jobs held every place for minutes.
- **A small message had a description of 31 MB**, for which it was read whole for each write.
- **Bodies were decoded under a turn of the deliveries** when the row lacked parts.
- **A place was held while a job waited for a connection.**

## Spec Change Log

## Review Triage Log

Two independent reviews on 2026-12-23 and 24, of the protocol and of what hostile clients and senders can do, then one of the fixes.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | `ENVELOPE` lost recipients past the size of the row | patch | Long lists are read from the message, piece by piece |
| 2 | An empty multipart was told as a part without a type of its own | patch | It has one empty text |
| 3 | `EXPUNGE` was told with a `FETCH` by number that was refused | patch | Withheld by the name of the command |
| 4 | The last address of a cut list was one nobody wrote | patch | What a list is cut in is left out |
| 5 | An address without a domain was dropped | patch | Told with an empty host |
| 6 | `BINARY.SIZE` of a part that is not there | patch | The item is left out |
| 7 | An empty subject was told as none | patch | Read from the header |
| 8 | A Mailbox named `NIL` was not quoted | patch | Quoted |
| 9 | One account kept the others from reading for more than a minute | patch | Two jobs at once for an account, each of 1 MiB at most |
| 10 | A crafted message took minutes to describe | patch | A limit on the length, and the parts kept for the time of the answer |
| 11 | A `FETCH` held the turn of the deliveries for seconds | patch | Only the places of the parts are read in it |
| 12 | Places of the server were held while waiting for a connection of the account | patch | The place is taken last |
| 13 | A long quoted name cut in the middle gave invented addresses | patch | Read again from where it opens |
| 14 | Messages of hundreds of files were told without some of them | patch | Each distinct text is kept once |
| 15 | Seven of these rules were held by no test | patch | One test for each |

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `fuzz`, `burst` -- expected: exit 0
- `sh tests/e2e/run.sh smoke`, `mail` -- expected: exit 0
