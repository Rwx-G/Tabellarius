---
title: 'Story 3.7: Flag, copy, move and delete messages across Mailboxes'
type: 'feature'
created: '2026-12-23'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-3-context.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The mail family only creates the role Mailboxes and delivers to Inbox. Nothing flags, copies, moves, appends or removes a message.

**Approach:** Pass A adds the ops and reads to `store`, and the append path to `delivery`, tested without a protocol. Pass B, after 3.5 and 3.6, puts the IMAP commands on top. The criteria of story 3.7 in `docs/prd/epics.md` apply.

## Boundaries & Constraints

**Always:**
- **Flags** are lower-case keywords of the message (`$seen`, `$draft`); `\Deleted` is on the membership. A change bumps every membership of the message; no change bumps nothing.
- **COPY and MOVE** onto another membership of the message add nothing, report its UID and clear its `\Deleted`; otherwise `\Deleted` is carried.
- **MOVE into the same Mailbox** gives a new UID and the old one vanishes: the membership found there is the one being moved, not another.
- **Removal:** a membership that is not the last just goes. The last one goes to Trash with a new UID, without `\Deleted`. It is destroyed instead from Trash or a Mailbox below it, with origin `Import`, or as a draft superseded by a save of the same draft. The owner confirmed on 2026-12-23 that a Mailbox below Trash counts as Trash and that the window stays at 60 s.
- **Superseded draft** (changed 2026-12-23, review: five unrelated drafts removed 30 s after a save lost four of them, where FR-54 destroys only the version a save replaced): the one `$draft` message an op removes from Drafts, at most 60 s after the latest save, which came after it, is still there and is a version of the same draft (it has the same Message-ID, or the same `In-Reply-To` and the same base subject, where two without one are equal). A save is an append, not a copy, a move or an import. The first removal of a draft spends it, so it destroys one draft at most. Several drafts in one op, or an op of 1,000 UIDs, which may be a slice, send all to Trash, and so does a changed subject for one old version.
- **Destruction** removes the message, its keywords and its empty thread, and lowers usage, which counts a message once. Blob collection does the rest.
- **Mailboxes:** `/` separates levels and missing parents are created. Rename keeps ids, UIDs and UIDVALIDITY, and takes the children along. Refused: deleting a role Mailbox or one with children, renaming Inbox, renaming below itself, and any rename that brings a role Mailbox below Trash (added 2026-12-23, review: its mail would be destroyed on expunge). Deleting applies the removal rule to each message. Mailboxes start subscribed.
- **Names** (added 2026-12-23, review: names that look the same were several Mailboxes) are normalized to NFC, for lookup as for creation. Refused: a level that starts or ends with white space, a character that shows nothing, but for U+FE0F right after one that shows and U+200C or U+200D between two that show, which emoji and Persian need. Names that differ by case alone stay different, as in IMAP and Dovecot, which an import needs.
- **Keywords** (added 2026-12-23, review: 1,000 messages with 1,024 short ones each took 237 MiB in one op): 128 per message, beside the 2 KiB in all.
- **Schema:** new tables only. The store creates missing tables at open but never alters one, and the interim host keeps its data.

**Never:** CONDSTORE, QRESYNC and pruning (3.8), index rows (3.9), quota enforcement (epic 12), training (epic 4), `\Recent` storage, a new dependency but `icu_normalizer` 2.4, which the graph has already (owner, 2026-12-23).

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Expunge | UID not marked `\Deleted` | untouched | N/A |
| Only draft | expunged 10 s after its save | in Trash | N/A |
| Target gone | COPY, MOVE, APPEND | nothing changes | typed error, `[TRYCREATE]` |
| Last UID given | COPY of several | none copied | `UidsExhausted` |
| Too large | APPEND above the setting | nothing stored | `NO [TOOBIG]` |

</frozen-after-approval>

## Code Map

- `crates/store/src/mailbox.rs:126` ops 1 and 2, `:185` `next_uid_validity`; `deliver_message.rs:224` its `apply`, `:447` tables, `:559` lifecycle
- `crates/store/src/tx.rs:829` `Prepare`: has no origin and exposes no multi-row query
- `crates/store/src/database.rs:735` table creation at open
- `crates/delivery/src/pipeline.rs:349` blob write and retry, `metadata.rs`, `turns.rs` memory bound
- `crates/tabellarius/tests/workspace_policy.rs:1996` sole builder check; `src/replay_tests.rs:845` generators
- `spikes/s5-imap/imaptest/classification.tsv`; prototype at `a3ac7c2:spikes/s5-imap/src/store.rs`

## Tasks & Acceptance

**Pass A, buildable now:**
- [x] `crates/store/src/tx.rs` -- `Prepare` gains `origin()` and `query_rows`
- [x] `crates/store` -- tables `vanished (mailbox_id, uid, modseq, vanished_at)`, `draft_saves (mailbox_id, uid, saved_at)`, `mail_usage (id, bytes)`, `unsubscribed (mailbox_id)`, with lifecycle entries
- [x] `crates/store` -- the ops below, in the `mailbox` family, all declared `Grows`
- [x] `crates/store` -- `DeliverMessage` updates usage, payload unchanged. In an older account the first op that changes usage counts all messages; until then the read sums them
- [x] `crates/store` -- reads: Mailboxes with counts and subscription; memberships with flags by UID range; changed and vanished since a MODSEQ; usage
- [x] `crates/delivery`, `layers.toml`, spine AD-2, AD-7, AD-28 -- `Delivery::append` shares the parsing, memory bound and blob retry; edge `imap -> delivery`; state the same-Mailbox MOVE and the "another message" draft rule
- [x] tests -- matrix, replay generators, fixtures, fuzz seeds, policy check extended to append, kill loop with moves, expunges and destructions that checks usage

| No. | Op | Prepared fields, beside `modseq` and `changed_at` |
|---|---|---|
| 3 | `AppendMessage` | place, new_thread, blob, size, received_at, metadata, keywords, deleted, saves_draft |
| 4 | `ChangeFlags` | messages (id, added, removed), mailbox, marks (uid, deleted) |
| 5 | `CopyMessages` | from, to, items (message, from_uid, uid, `Added {deleted}` or `Existing`) |
| 6 | `MoveMessages` | as 5 |
| 7 | `RemoveMessages` | mailbox, trash, items (uid, message, `Unlinked`, `Trashed {uid}` or `Destroyed`), spends_draft_save |
| 8 | `CreateMailbox` | created (id, name, uid_validity) |
| 9 | `RenameMailbox` | renamed (id, name), created |
| 10 | `DeleteMailbox` | as 7 |
| 11 | `SubscribeMailbox` | mailbox, subscribed |

**Pass B, after 3.5 and 3.6:**
- [x] `crates/imap` -- STORE, COPY, MOVE, EXPUNGE, UID forms, APPEND, UIDPLUS codes; origin `User` and the client `ID` in each batch; COPY is one batch, the others may be split
- [x] `crates/imap` -- STORE commits one slice of `MAIL_OP_MESSAGES_MAX` per batch: a batch holds all its ops in memory
- [x] `crates/imap` -- never STORE and EXPUNGE in one batch: the removal rule reads the flags as the ops before it left them. A removal of several slices uses full ones, but for the last
- [x] `crates/imap` -- compute only the STATUS items a client asks for, and never call `mailboxes_with_counts` for a plain LIST: for 100,000 messages the counts with sizes took 60 ms, the total and `\Deleted` alone 4 ms
- [x] `crates/imap` -- changes of other sessions as untagged responses, EXPUNGE only where RFC 9051 allows
- [x] `tests/e2e`, `nightly.yml` -- imaptest scripts, with the reason of each divergence

**Acceptance Criteria:**
- Given an account written by the previous build, when it opens and receives a message, then its mail is intact and usage equals the sum of its messages
- Given ten draft autosaves under a manual clock, when the last draft is expunged 61 s later, then it alone is in Trash

## Implementation Notes

Pass A (2026-12-23):

- **Ops.** One module per op or pair of ops in `crates/store/src`, with what they share in `mail_change.rs`. Copy and move have one payload form, and so have removal and Mailbox deletion. An op takes `MAIL_OP_MESSAGES_MAX` (1,000) UIDs; past it the caller pushes one op per slice in one batch. `DeleteMailbox` has the same bound. At first the slices of its messages went before it in one batch, which kept the writer for 17 s with 300,000 messages. Since the audit of the epic (2026-12-24) each slice is a batch, with `remove_before_deletion`, and a `DELETE` that is cut leaves the Mailbox with the rest.
- **Fate of a removed message.** `Prepared::find` in `remove_messages.rs` is the one place. `counts_as_trash` and `superseded` hold the two rules the owner settled.
- **The draft rule reads the state before the op, not before the batch.** `prepare` sees the earlier ops of its batch, so a caller that clears `$draft` and removes the message in one batch gets Trash. IMAP sends them as two commands.
- **What tells the same draft.** The same Message-ID proves it. Two different ones prove nothing, since a client may give each version its own: then `In-Reply-To` and the base subject must both be the same. A User who changes the subject between two saves finds one old version in Trash. What is left: two new drafts with the same subject or none, one of them deleted alone within 60 s of a save of the other.
- **The worst op** is `ChangeFlags` that replaces 128 keywords of 1,000 messages by 128 others: 0.2 s, a payload of 4.2 MiB and some 20 MiB of memory in a release build, where 1,024 short keywords each took about 110 MiB. A batch adds up its ops, hence the note for pass B.
- **The blob collection** lists the directories in a pool job of its own, before it waits for a read connection.
- **Older accounts.** `crates/delivery/tests/fixtures/account-before-usage/` was written by the build of 8029f7e. A log recorded by that build and replayed by this one has a `mail_usage` row its original gets at its next change.
- **Queries.** Every statement that runs per message searches an index (`no_message_costs_a_scan`). 50,000 messages moved in one batch took about one second in a debug build on a development machine.
- **A defect of before, found by the kill loop.** The blob collection and the pass over the open intents took a read connection without waiting for their turn. With every connection in use the pass failed with `Closed`, and a session that had its turn could be left without one and fail the same way. Both wait now (`the_maintenance_waits_for_a_read_connection`).

Pass B (2026-12-24):

- **A message of `APPEND`** goes to the spool: in memory when its whole room is there, of which one account has 512 KiB at most, else in a file with one of 16 places, 2 for each account. A client that sends nothing of it for 60 seconds loses its session. Whether it may come is answered before a client that waits sends it. One sent without waiting is read, dropped and then refused; one larger than the limit by more than 64 MiB ends the session. `MULTIAPPEND` is not offered. The quota is enforced by epic 12.
- **UTF-8.** A header with a byte past ASCII is refused unless the client enabled `UTF8=ACCEPT` or used the `UTF8 (...)` form (RFC 6855, section 4).
- **`STORE`.** `ChangeFlags::outcome` says up to where the changes of others have to be told for the client not to hear of its own. A slice has 1,000 messages at most, and fewer with many keywords: 1 MiB is shared by the changes of all the sessions, and each keyword counts for 128 bytes and twice its text. System flags that the server does not have are ignored.
- **Messages that are gone.** By number, `STORE` answers `NO [EXPUNGEISSUED]`, unless it is silent and changed some (RFC 2180, section 4.2). `COPY` and `MOVE` answer `OK` with the UIDs of those that were there, and `NO` when none was. By UID nothing is said.
- **`*` among the UIDs** is the highest one there is when the command runs, not the last one the client knows: `5:*` would else reach below 5.
- **A removal that is refused** ends `EXPUNGE` with that `NO`. `CLOSE` has no such answer (RFC 9051, section 6.4.1): it says why in an untagged `NO`, closes the Mailbox and answers `OK`.
- **Waits.** The answer of a large `COPY` has places among the long commands until it is sent. The next command sends it before it waits for anything.
- **`COPY`** takes 5,461 messages at most, what 1 MiB has room for, since it is one batch. `MOVE` tells `COPYUID` after each slice and its removals at the end.
- **For story 3.9.** `commit_removal` in `crates/imap/src/connection/message.rs` makes every batch of `EXPUNGE` and `CLOSE`. Those of `MOVE` and `COPY` are in `transfer`.
- **Memory.** `crates/imap/tests/memory.rs`: 19 sessions that change 200 messages at once take 0.5 to 0.9 MiB together, and 2 that send 50 MB each 0.5 MiB.
- **imaptest** runs ten clients that also add, flag, copy and expunge. It found a keyword told before it was in `FLAGS`. Beside what story 3.6 listed, it still finds `SEARCH` (story 3.9), `\Recent`, a source route and a NUL in `BODY[]`, each with its reason.

## Spec Change Log

## Review Triage Log

Pass A, independent review of 2026-12-23. No message is lost outside the rule on drafts.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | Unrelated drafts removed soon after a save are destroyed | patch | A save destroys one earlier draft at most, and only another version of its own: same Message-ID, or same answers and subject |
| 2 | One op on many messages with many keywords takes 237 MiB | patch | The keywords of a message are capped, and pass B commits a slice of STORE at a time |
| 3 | A Mailbox with a role, renamed below Trash, has its mail destroyed | patch | Refused, and every rename that leads to it |
| 4 | Blob collection holds a read connection while it lists the directories | patch | It lists first |
| 5 | Two names that look the same are two Mailboxes | patch | NFC, no outer white space, no invisible character but those that emoji and scripts need |
| 6 | AD-7 speaks of the flags before the batch, the code of those the op finds | patch | AD-7 and the epics say what the code does |
| 7 | The counts of a Mailbox cost 60 ms for 100,000 messages | patch | A task of pass B |
| 8 | The retry of an append whose blob is gone has no test | patch | Added |

Left as it is: two new drafts with the same subject, or none, cannot be told apart within the window.

Pass B, independent review of 2026-12-24.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | `UID EXPUNGE n:*` reads `*` as the largest number, and removes messages the client did not ask for | patch | `*` is the highest UID the Mailbox has |
| 2 | An answer of `COPY` that is not sent waits with places others need | patch | Sent before any wait |
| 3 | An account can take the memory of all the appends and go silent | patch | A share for each account, and a limit on the silence |
| 4 | `EXPUNGE` and `CLOSE` say `OK` when the removal was refused | patch | `NO`, and for `CLOSE` an untagged `NO` before its `OK` |
| 5 | Six rules had no test that fails without them | patch | Added |

The memory of the marks `FETCH` sets was not counted with that of the other changes: found when pass B met story 3.6, and counted.

## Design Notes

**Fixtures are permanent.** Each new variant adds one golden envelope and one line in `registered-ids.txt`; the two existing envelopes stay byte for byte. Until the merge to `main` a new payload may still change. After it, any change of a field is a new version, with the old decoder kept. The request form before `prepare` is never stored, so 3.8 can add `UNCHANGEDSINCE` freely.

Removals are `Grows` too: they add vanished rows. The disk reserve refuses external input only, so it does not stop an expunge.

## Verification

**Commands:**
- `sh scripts/check.sh pr`, `kills`, `fuzz` -- expected: exit 0
- `sh tests/e2e/run.sh smoke`, nightly imaptest (pass B) -- expected: exit 0
