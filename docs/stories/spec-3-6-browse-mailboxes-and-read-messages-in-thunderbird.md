---
title: 'Story 3.6: Browse Mailboxes and read messages in Thunderbird'
type: 'feature'
created: '2026-12-23'
status: 'ready-for-dev'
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
- [ ] `crates/types/src/limits.rs` -- limits above
- [ ] `crates/store` -- reads missing: pages of messages for FETCH, a blob from an offset, counts by item
- [ ] `crates/imap` -- view and its changes; LIST and patterns; STATUS, SELECT, EXAMINE, CLOSE, UNSELECT, NAMESPACE; FETCH and its writer; folders; QUOTA; capabilities
- [ ] `crates/tabellarius` -- wiring, events
- [ ] `fuzz` -- LIST options, patterns against a slow matcher that is right, sections and partials against the bytes; the session target signs in
- [ ] tests -- each row of the matrix; a model of several sessions on one Mailbox, whose clients end up with the state of the store; memory of a FETCH of the largest message with a client that reads slowly
- [ ] e2e -- a message sent to port 25 is fetched byte for byte, before and after a restart; UIDs and UIDVALIDITY hold
- [ ] nightly -- imaptest from the image of S5, scripts of the commands that exist, each divergence with its reason
- [ ] `docs/operations`, `docs/prd/epics.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given 50,000 messages in a Mailbox, when a client selects it and fetches the flags of all, then the memory of the session stays in its line and other sessions of the account are answered meanwhile
- Given a client that reads one byte a second, when it fetches the largest message, then no other session waits for a connection it holds

## Implementation Notes

## Spec Change Log

## Review Triage Log

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `fuzz`, `burst` -- expected: exit 0
- `sh tests/e2e/run.sh smoke`, `mail` -- expected: exit 0
