---
title: 'Story 2.9, part 2: Deliver a message durably into one account'
type: 'feature'
created: '2026-12-22'
status: 'done'
baseline_commit: '6fb4f67'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** An account has Mailboxes and nothing puts a message in them.

**Approach:** Add the crate `delivery`, whose one function `deliver` takes a message to one account, and give `store` the mail tables of `account.db`. Success is told only once blob and rows are on stable storage.

## Boundaries & Constraints

**Always:**
- **One builder:** `delivery::deliver(message, recipients, origin)` alone can build `DeliverMessage`; no other crate can name its constructor, which a policy test or the compiler proves. The steps of later stories (Sieve and vacation, spam verdict, quota admission, index rows) are named in one place, with what `origin` skips, and hold no code.
- **Recipients:** those `directory` resolved, taken again on one snapshot at the time of the delivery. An account named twice gets one copy. A closed account gives a refusal and nothing is stored; a suspended one receives. Several accounts give a typed answer that nothing was stored (story 2.12 fans out), never one copy out of two.
- **Bytes:** what is stored is the trace headers this delivery adds (`Return-Path` from the envelope sender, RFC 5321 section 4.4, `<>` for the null one) then the received bytes, unchanged. A `Return-Path` the peer sent stays below and does not count. The caller gives further trace headers (`Received`, story 2.10) as text it built; none of them can carry a line end from the peer.
- **Order:** the message is read (`mime`) and its blob written and synced before the commit; `deliver` answers after the commit. A blob found stored, then collected before the commit (`BlobRefusal::Missing`), is written again and the op submitted again, a bounded number of times.
- **Tables (AD-7, AD-4):** messages, memberships, threads, keywords, changelog and what the thread choice needs, in the `mailbox` family of `store`, op-logged and registered with their lifecycle. A row of a message holds what a client lists without opening the blob: size, dates, envelope headers, structure, preview, whether it has an attachment, and which limit stopped the reading, so that partial metadata say so. Personal data stay in `account.db`.
- **In `prepare`:** UID and `uid_next` of the Mailbox, the MODSEQ (the `seq` of the op) and `highest_modseq`, the thread. `apply` reads nothing outside its transaction. The op carries the metadata, never the body.
- **Thread:** the thread of the message named latest in `References`, then `In-Reply-To`, that the account has and whose base subject is equal; else a new one. Threads are never merged, and a message whose references arrive later stays where it is. A repeated `Message-ID` is another message. The rule is bounded work whatever the number of references and of messages.
- **Blocking work:** reading, hashing, sealing and syncing do not run on the threads of the async runtime; how many run at once is bounded, and so is the memory they hold together.
- **Cost of the metadata:** a hostile message cannot make its row much larger than an ordinary one: one limit bounds the encoded metadata, in `types::limits`, and what is cut says so.
- **Logs:** no address, subject, identifier or file name.

**Never:** no SMTP, no spool, no `queue.db`, no IMAP or JMAP reading, no quota decision, no dependency that is not in the Stack table.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Deliver | one account | in Inbox, next UID, the bytes read back equal those above | N/A |
| Same bytes twice | one account | two messages, one blob | N/A |
| Two at once | one account | two UIDs, both increasing with the MODSEQ | N/A |
| Limits | a message past each limit of `mime` | stored whole, its row says which | N/A |
| Empty message, no header | bytes | stored | N/A |
| Closed; suspended; removed since it was resolved | recipient | refusal; delivered; refusal | nothing stored on a refusal |
| Two accounts | recipients | typed answer, nothing stored | N/A |
| Blob collected between write and commit | seam of the store | written again, delivered once | after the bound, a temporary failure |
| Disk full; writer stopped | at the blob, at the commit | temporary failure, no row; the blob, unreferenced, is left to collection | N/A |
| Kill at any step | - | either nothing or all of it after the start | N/A |
| Threads | reply; reply with another subject; reply before the original; two parents in two threads; 1,000 references; the same `Message-ID` twice | as the rule says, given as a table | N/A |
| Clock | received time before the last one | UIDs and MODSEQs still increase | N/A |
| Caller goes away | the future is dropped | the delivery ends either way, and leaves nothing half made | N/A |

</frozen-after-approval>

## Code Map

- `crates/mime` (part 1) -- `read`, `Message`, `Bodies`, limits; its cost, 128 MiB at the worst for 50 MB, bounds how many may run at once.
- `crates/store/src/{mailbox,blobs,writer,intents,registry,lifecycle}.rs` -- the `mailbox` family, `write_account_blob` and its `prepare` check, seams, collection.
- `crates/directory/src/{service,snapshot}.rs` -- the state of an account by its id. Story 2.6 (branch `feat/story-2-6-aliases`, not in this tree yet) resolves an address to accounts, each with its state, and to the tag of a plus-address. `deliver` takes accounts by id with that tag, in a type of `delivery` that story 2.10 fills from it, so nothing here waits for 2.6.
- `crates/directory/tests/durability.rs`, `crates/tabellarius/src/{registry,replay_tests}.rs`, the `startup` and `kills` tiers of `scripts/check.sh` -- to extend.
- `layers.toml` -- the crate and its edges are those of AD-2.
- Spine: AD-4, AD-5, AD-6, AD-7, AD-8, AD-11, AD-15, AD-17, AD-28. NFR-4, NFR-7, NFR-11, NFR-15.

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- limits, ids.
- [x] `crates/store` -- mail tables, ops, lifecycle, blob reference columns, changelog.
- [x] `crates/delivery` -- the pipeline.
- [x] `crates/tabellarius` -- wiring, registry. (The registry, and the pipeline in its tests: the server builds it with its first caller, see the notes.)
- [x] Tests -- one per matrix row; replay of `account.db` with deliveries; golden fixtures; the forced-kill loop delivers; a property: any bytes delivered are read back; the row of a message stays within its limit.
- [x] The startup data set filled through `deliver` (10,000 messages in most accounts and 50,000 in one, built once per run), or the largest that the tier can build in a time worth its price, measured and explained.
- [x] A throughput tier for the nightly job: 75 KB median mix, 2 cores, at least 10 messages a second without a growing backlog.
- [x] Spine if it differs, `CHANGELOG.md`, `docs/testing.md`, `docs/security/threat-model.md`.

**Acceptance Criteria:**
- Given the nightly forced-kill loop running deliveries, when the process is killed at random points, then every delivery that returned success is present, no message row exists without its blob, and the integrity checks pass.
- Given `sh scripts/check.sh`, `audit`, `TABELLARIUS_KILLS=40 kills`, `startup` and the throughput tier, when they run, then they exit 0.

## Implementation Notes

- **The function is a method.** `Delivery::deliver(store, directory, message, recipients)`: the bounds hold for the server only if every caller shares one `Delivery`, so it is a value and not a free function. Store and directory are arguments, as they are for the functions of `directory`.
- **One builder.** `store` owns the op and `delivery` is another crate, so the compiler cannot reserve the constructor. `MailboxOp::deliver_message` is the only one, the content of `DeliverMessage` is private, and a workspace policy test fails when the sources of a crate other than `delivery` name it. An op read back from a log can be built from its bytes, but `prepare` refuses it.
- **Recipients.** `delivery::Recipient` holds an account and the tag of the plus-address, which its `Debug` form leaves out. The state of the account is looked up after the wait for a turn. An account closed between that and the commit still gets the message: it is in a closed account, as one that came a moment before.
- **Bytes.** `ReturnPath` and `TraceHeader` are built by functions that refuse every control character and a line longer than RFC 5322 allows; lines are folded here. A message that begins with a space or a tab has an empty line put before it, or it would continue the last trace header. The origin decides the trace headers, so the constructors of `IncomingMessage` tell it: `mail` takes a `Return-Path` and the other headers, `notification` has the null one, `import` takes none and is stored byte for byte. The message is read (`mime`) with its trace headers in place, so the ranges of its parts are those of the blob.
- **Turns.** A delivery takes its memory first (its bytes and `mime_read_memory_max_bytes` of its size), then one of `DELIVERIES_READ_AT_ONCE` places. A message that needs more than `DELIVERY_SMALL_NEED_MAX_BYTES`, which one of about 300 KB does, takes its memory from a share of its own and may have half of the places, so large ones never keep a small one waiting. The place is held until the blob is synced. The memory of the reading is given back once it is read, that of the bytes, of the row and of the identifiers answered once the op is committed. Both move into the work on the blocking pool, so a caller that goes away does not free what is still used. The caller gives a reader, not bytes: what it keeps on disk is not in memory while it waits.
- **Memory budget.** `DELIVERY_MEMORY_BYTES` (256 MiB) does not fit in what the budget of NFR-1 has left, and is not a line of it: that budget is about a server at rest, which delivers nothing. It is checked at compile time against NFR-2 instead (the ceiling at rest and the deliveries together under 1 GB), and against the largest message of the default limit, which must fit in the share of the large ones (176 MiB, the small ones have 80). Two of those are read one after the other. `mime_read_memory_max_bytes` gives the bound of part 1 for any size; its cost test and its fuzz target now use it.
- **The row.** `MessageMetadata::fit` cuts what `mime` read to `MESSAGE_METADATA_MAX_BYTES` (16 KiB): texts at 1 KiB, a file name before its extension, then whole items in order, the senders before the recipients, and the first parts. `Partial::Row` says that something was cut, beside the limits of `mime`. An over-long `Message-ID` is left out, since a cut one could be another. Measured: 261 bytes for an ordinary message, 7.6 KB for one to 100 people with 50 files, 16,354 bytes for the worst of the hostile ones.
- **Tables.** `details` is one encoded column with a version of its own, whose first form is pinned by a test; what a query needs has its own column. `threads` has rows so that an id is never given twice. A membership repeats the time the message was received, which never changes, for the index a client's list by date reads. The change log has an entry for the message, its thread and the Inbox. Its pruning, and the reading of all this, come with the stories of IMAP and JMAP; the lifecycle registry has the retention.
- **Threads.** One lookup in a partial index per identifier, in the order of the rule, and at most `THREAD_CANDIDATES_MAX` of them. Among messages with the same `Message-ID` and subject, the first one delivered gives the thread. The base subject is without the prefixes of other languages (`AW:`, `TR:`), which RFC 5256 does not name: `PREFIXES` in `mime` says why. A message without a `Message-ID` is in no index.
- **UIDs.** The last value is not given, so that `UIDNEXT` stays a number a UID can have; the Mailbox then refuses messages.
- **Errors.** Everything of the store is temporary, an account without its Mailboxes included: the intent that creates them is retried.
- **A commit that is not synced.** SQLite writes the last frame of a commit, then syncs the WAL (`SQLITE_IOERR_FSYNC` when that fails), then notes the frames in the wal-index. A failure of the last two leaves a WAL that may be whole, so its transaction may be back at the next start. The store now stops the writes of that database, as after a failed rollback, and says so with an error of its own (`StoreError::CommitUnknown`): the next commit would otherwise reuse the frames and the UID. Every error of a commit that does not come surely before its last frame is whole (disk full, a failed write, a constraint, a lock) counts as such. The failure to sync the directory of a new WAL was reported by nobody: SQLite ignores it, and a commit could be told of and go with its WAL. The VFS now syncs that directory itself, once for each opening, and fails the commit (`SQLITE_IOERR_DIR_FSYNC`).
- **Debug forms** of what is read of a message have sizes and counts, written by hand. `DeliveryError::Unreadable` keeps the kind of the error alone, not its source: the reader is the caller's, who can log what it said.
- **The kill loop** gives each delivery a received time of its own, which its row keeps. So a row names its delivery, even among two with the same bytes: no delivery has two rows, and each answered one has the row it was told of. That contains the two checks of the review on distinct places and on the count of each `Message-ID`.
- **Blob lost.** A key that retires during the writing (`AccountBlobKeyRetired`) is handled as a collected blob: written again, within the same bound.
- **Steps to come.** `delivery::Step` names them, with `is_skipped_by(origin)`. An import skips the spam verdict too (epic 6 says so, AD-28 named Sieve alone): the spine now says it.
- **No caller yet.** The server builds no `Delivery`: nothing would call it before story 2.10, and it holds no state to keep. That story builds one, and exports `memory_in_use` as the metric the conventions ask for.
- **Startup data set.** The whole of it, 540,000 messages. On a disk that other work shared, 11,800 deliveries took 262 s, so the set would take over three hours, nearly all of it waiting for syncs. In memory, with the test built for release, it takes under two minutes and under 3 GB. The start does not read it from a disk then, but it never did: the files had just been written. The server accepts after 23 to 30 ms, as with 11,800 messages: it opens an account at its first use.
- **Throughput.** The tier runs the mix on two cores, flat out for the figure, then at 10 messages a second for a minute whatever became of those before, and compares the smallest backlog of the last quarter with that of the second one. Flat out it gave from 64 to 151 messages a second on a development machine, other work sharing the disk. The comparison was of the means at first: one run had up to 123 messages on their way, and a mean of 7.7 in the last quarter where 10 more than in the second one failed. The code before and after the review was then run in turn, three times each, beside a probe that syncs a small file: both had peaks, and the two large ones (23 before, 26 after) came with a sync of the probe that took over two seconds. The disk stopped, not the pipeline; the largest peaks were not probed. So the smallest backlogs are compared: a stall is caught up with and leaves them as they were, and a pipeline that is too slow makes them grow.
- **`a_blocked_writer_stops_the_watchdog_pings`** (process tests) failed once here on a loaded machine: a ping had 400 ms to come. It has two seconds now, as its neighbour got more time on the epic branch.
- These guards were broken one by one in a copy of the tree, and a test failed each time: the checks of the trace headers and of the size announced, the state looked up after the wait, the refusals, the second writing, for a lost blob and for a retired key, and its bound, the turns, the limits of the row and what says it is cut, the order and the bound of the thread choice and its index, the UIDs and MODSEQs, the change log, the op read back, the one builder, the kill loop told of a delivery that never was, what the debug form of a recipient leaves out, and the throughput tier given a pipeline of eight messages a second. After review: the empty line before a blank, an import left as it was, the recorded origins, the metadata against the message, the place held until the sync and the memory until the commit, the two shares and the places of the large ones, a commit of unknown outcome that stops the writes, a full disk that does not, the sync of the directory, the prefixes, the index by date and its column, the case of keywords, the debug forms, and, in the kill loop, a second delivery made and an entry of the change log missing or wrong.

## Spec Change Log

- 2026-12-22: `deliver` is a method of `Delivery` and takes the store and the directory too; the frozen text gives its three other arguments. Nothing else of the frozen block was changed or left out, but for the wiring in the running server, which waits for its first caller (notes above).
- 2026-12-23, after review: `deliver` takes no `origin`. The constructor of the message gives it, with the trace headers it goes with, so that an import with a trace header, or mail without its `Return-Path`, cannot be written. AD-28 and epic 2 say so.
- 2026-12-23, after review: an import has no `Return-Path` of ours, and an empty line may stand between the trace headers and the bytes received. The frozen text ("the trace headers this delivery adds, then the received bytes, unchanged") holds for every byte received.
- 2026-12-23, after review: "a kill or an error leaves nothing or all of it" has one exception, a commit the disk could not sync, whose outcome is known at the next start (notes above).
- 2026-12-22: the limit on the size of a message (`Partial::Size`) is not reached in the test of the limits: it takes a message of 4 GiB, eighty times the default limit.

## Review Triage Log

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | A message whose first byte is a space or a tab extends the last header the server adds (two reviewers) | patch | An empty line goes between the two, as Postfix does; test, threat model |
| 2 | No test compares the metadata read by `mime` with those stored | patch | One message with every field present and distinct, its whole row compared with a literal |
| 3 | The kill loop skips the content of a row whose blob another row names, and can miss a message lost or doubled among the repeated pairs | patch | Blob to `Message-ID` map, places acknowledged all distinct, acknowledged at most as many as stored for each `Message-ID`; every delivery can be told from the others |
| 4 | The kill loop is said to compare the change log with the rows and counts one kind of entry | patch | The entries are compared with the rows by id and `seq` |
| 5 | The change log entry of a message that joins a thread is not tested | patch | Test |
| 6 | The origin recorded in the op log is not tested | patch | Test, one delivery for each origin |
| 7 | Nothing shows that `deliver` holds its counted memory and its place as long as it says | patch | Test at the two seams |
| 8 | An imported message gets a `Return-Path` that was not in it, so its size and bytes differ from what its client has | patch | An import is stored as it was, and the type makes a trace header on one impossible |
| 9 | Two messages above 2 MB keep every small one waiting | patch | Large messages have a share of the memory of their own |
| 10 | "On any error, nothing of the message is in an account" is false when the sync of the commit fails: its frame may be valid at the next start | patch | A database whose commit could not be synced stops its writes; the outcome is documented as unknown; test |
| 11 | A reply under a localized prefix (`AW:`, `SV:`, `TR:`) never joins its thread, for good | patch | The common ones are removed from the base subject |
| 12 | Listing a Mailbox by date reads every row of it, the main query of a client | patch | `received_at` in the membership, with an index |
| 13 | `Debug` prints subjects, names and previews | patch | Written by hand: sizes and counts |
| 14 | The errors are said to hold nothing of a message, but one shows the error of the caller's reader | patch | Only its kind is shown, the sentence is made exact |
| 15 | A keyword could be there twice in two cases | patch | A check in the table: lower case only |
| 16 | The identifiers answered are held and not counted (two reviewers) | patch | Counted |
| 17 | The test of the query plan copies the query; its name says more than it checks | patch | One constant, another name |
| 18 | A randomized test cannot be given its seed again | patch | Environment variable |
| 19 | The kill loop may fail on a slow disk when the blob is collected at every try | patch | The child tries again |
| 20 | A reader that never ends holds a place and its memory | patch | What a caller must give is documented: bytes it has already |
| 21 | A `Return-Path` made of spaces only | patch | Refused |
| 22 | `<` or `>` in the envelope sender | dismiss | A quoted local part may hold them (RFC 5321, section 4.1.2) |
| 23 | An account closed after its state was read gets the message (two reviewers) | dismiss | As one that came a moment before, and nothing is lost; documented on `deliver` |
| 24 | A retry stores the message twice, and `deliver` takes no key | dismiss | The record of an applied intent and the import mapping are other rows of the same batch (AD-27, AD-28): stories 2.12 and 6.2 add them without a change to the payload of the op |
| 25 | The row lacks line counts, decoded sizes, `References`, repeated headers | dismiss | The row serves lists; `BODYSTRUCTURE` and the whole of a message come from `mime` over the blob (story 3.6). Written on `MessageDetails` |
| 26 | Exhausted UIDs and a size that does not match are called temporary | dismiss | A spool that lost bytes and a full Mailbox are faults of this server: the sender must keep the message |
| 27 | Nothing prunes the change log | dismiss | Story 3.8 does, with the floor of each Mailbox that must rise in the same op; no client reads the log before it |
| 28 | An older copy of an account database that an operator accepts gives UIDs again | hand-over | Acceptance criterion of the story of that command, which does not exist yet |
| 29 | The backlog of the throughput tier may grow by ten messages in a minute | dismiss | The same tier measures the rate flat out, which must exceed the one offered |

## Design Notes

- **Working rules.** The orchestrator owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash and `TABELLARIUS_TARGET_VOLUME` set to the volume named in the brief, and do not edit a script while it runs. Files stay LF, without U+2014 or emoji, and no file has a name Windows refuses. Nothing is deferred: finish it or report it. Break each guard once to see a test fail.

- **What part 1 found:** a message is read whole into memory (`mime` takes the bytes and may change them while it reads, then gives them back), so what bounds the readings at once is the size of the message plus `MIME_READ_MEMORY_MAX_BYTES`. The memory budget of `types::limits` is checked at compile time and has little left: count what this story takes there, and say so if it does not fit.
- **Shared machine:** other lanes and other projects run beside this one. Use the volume of the brief alone, stop your own processes by PID, and do not let a test depend on how fast the machine is.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `sh scripts/check.sh audit` -- expected: exit 0
- `TABELLARIUS_KILLS=40 sh scripts/check.sh kills` -- expected: exit 0
- `sh scripts/check.sh startup` -- expected: exit 0
