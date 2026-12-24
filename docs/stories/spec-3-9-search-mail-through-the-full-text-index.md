---
title: 'Story 3.9: Search mail through the full-text index'
type: 'feature'
created: '2026-12-23'
status: 'in-progress'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-3-context.md'
  - '{project-root}/.claude/rules/rust.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Stored mail cannot be searched: no index, no query language.

**Approach:** The pure crate `query` holds the AST; `search` computes index rows and alone turns the AST into SQL and FTS5. Pass A is everything below IMAP; pass B connects IMAP. Every criterion of story 3.9 in `docs/prd/epics.md` applies.

## Boundaries & Constraints

**Always:**
- **Tables.** Two FTS5 tables, `content=''`, `contentless_delete=1`, rowid = message id. `search_words`: subject, sender, recipients, cc, bcc, body, attachment names; `unicode61 remove_diacritics 2`, `detail=full`, no prefix index. `search_parts`: the same without the body; `trigram remove_diacritics 1`.
- **Folding.** One function for rows and queries turns `œ`, `æ`, `ß` into `oe`, `ae`, `ss`; FTS5 folds the rest.
- **Matching.** A text key is a phrase whose last word is a prefix; a last word under 3 characters matches whole. Header and attachment-name keys of 3 characters or more match any substring through `search_parts`. `TEXT` reads every column, `BODY` the body and attachment names. Text without a letter or digit matches nothing, empty text everything. User text reaches FTS5 only as a quoted string.
- **Body.** The text parts, attached messages included; in an alternative, the first that shows text; HTML as text. The first 1 MB of UTF-8 is indexed.
- **Writes.** Rows are written with `INSERT OR REPLACE`, in the transaction of the message. A batch that adds or destroys a message without its index rows is refused.
- **Deletion** is `DELETE ... WHERE rowid = ?` with the op that destroys the message. Daily maintenance runs bounded `merge` steps, which drop the words of deleted messages.
- **During a rebuild** a search with a text key gets `NO [UNAVAILABLE]`: a partial answer would look complete, and `NOT BODY x` would name messages a client may then delete.
- **Rebuild.** Background, newest first, in small batches between other writes, from the blobs. Its cursor is durable, so a restart resumes. A message destroyed meanwhile, or whose blob was collected, gets no row; one whose blob cannot be read gets an empty row and a log line.
- **Cost.** Before running: at most 16 text keys, 64 keys, depth 8. While running: a progress handler every 100 SQLite steps stops the statement at a 2 s deadline or when the caller left. One search per account and 4 in all; others wait within the same deadline. Every limit is in `types::limits`.
- No searched or indexed text in a log or a `Debug` form.

**Never:**
- Attachment contents, SORT, THREAD, JMAP; an index row in an op; a new dependency.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Accents | `réunion` | `REUNION`, `reunion`, decomposed form | N/A |
| Inside a word | `FROM martin` / `BODY union` | finds `jmartin@` / not `réunion` | N/A |
| FTS5 syntax | `a" OR *` | plain text | N/A |
| Other header | `HEADER X-Foo bar` | read from the blobs of the messages left by the other keys, 1,000 at most | too costly |
| Too costly | a limit passed | connection reusable at once | `NO [LIMIT]` |
| Killed during rebuild | restart | resumes, no message missing | N/A |

</frozen-after-approval>

## Code Map

- `crates/store/src/tx.rs:562` `schema_rule`, `:528` `confined_rule`: refuse the virtual table, its shadow tables and `PRAGMA data_version`, which FTS5 runs on insert
- `crates/store/src/writer.rs:234` `Batch::derive`, `:826` refuses a family without an op in the batch; `:906` `rebuild`: one transaction, no blob
- `crates/store/src/database.rs:660` `settle_derived` drops a stale table at each open
- `crates/delivery/src/steps.rs:46`, `pipeline.rs:122` `ReadMessage::of`, `:403` `commit`, `:439` row memory
- `crates/mime/src/shown.rs:79` `preview`: the only text extraction, private

## Tasks & Acceptance

**Execution, pass A (now):**
- [x] spine AD-17, AD-21 -- a builder may read blobs and run in steps; the matching rule
- [x] `crates/store` -- FTS5 admitted for a declared table and its shadow tables only; a derived table names the foreign op variants that must carry its rows; stepped builder, its cursor in a new bookkeeping table; read with a deadline; merge step
- [x] `crates/mime` -- public text extraction with a byte cap
- [x] `crates/query` -- AST, limits, fuzz target with seeds
- [x] `crates/search` -- family, rows, folding, translation, rebuild, lifecycle entries
- [x] `crates/delivery` -- the `IndexRows` step; row memory counted in the delivery's share
- [x] append and message destruction carry index rows, under the kill loop
- [x] `crates/vfs` -- `secure_delete` on each connection
- [x] `crates/types`, `crates/tabellarius` -- family id, limits; registry, rebuild task, replay test
- [x] tests -- the matrix; body word absent from database and WAL; kills during writes, deletes and rebuild, then FTS5 `integrity-check`
- [x] nightly `latency` tier -- 50,000 messages, 512 KiB cache, concurrent readers, warm and evicted OS cache
- [x] `docs/operations`, `CHANGELOG.md`

**Execution, pass B (after 3.7):**
- [ ] `crates/imap` -- SEARCH, UID SEARCH, CHARSET, `RETURN (MIN MAX COUNT ALL)` parsed locally since the codec refuses it, ESEARCH, `NO [LIMIT]`
- [ ] the batch of EXPUNGE and of the removal of a Mailbox carries index rows (`tabellarius_search::carry`); imaptest lists each substring divergence

**Acceptance Criteria:**
- Given a search at its deadline, when another session reads the same account, then it is not delayed by the search
- Given a store from before this story, when it opens, then mail still arrives during the rebuild and each message is indexed once
- Given a destroyed message, when the index of its account was merged, which is due 7 days after the oldest deletion that waits or once the deletions pass a tenth of the messages, then its words are in no index page; a merge that a stop cuts goes on at the next start, and another batch of the account passes between two of its steps

## Implementation Notes

- `searchable_text` (`crates/mime`) and the preview read a part with the same function. It reads the first `SEARCH_SOURCE_MAX_BYTES` of the body of each part: an HTML text that starts after more markup than that, after a picture written in the page for instance, is not indexed. That window was accepted in review; the operator documentation of this story has to state it beside the limit of 1 MB. The texts of encoded messages come after all the others, so the cap cuts them first.
- `check.sh cost` holds the extraction, the message read included, to the bound of the reading, in a process whose allocator gives back what is freed. With glibc as it comes, what the reading freed is not all given back: the process then peaked at 135.4 MB on the worst message known, for a bound of 134.2 MB, against 92 MB in use. The most in use on any message known is 110 MB. The memory a delivery reserves does not count what the allocator keeps, here or before this story, and the slack line of the budget, measured on an idle server, is smaller than this difference.
- Change of the folding and body rules, approved in review: characters that show nothing are left out of the text and of its measure, and `fold` drops them from rows and queries, so `in<U+00AD>voice` is found as `invoice`. One function has the set, `types::text::searched`. No white space or line break is in it. Three characters of it are drawn as a blank (U+2800, U+3164, U+FFA0): they become a space, or two words that are seen apart would be joined. A searched text of such characters alone is refused. U+200B is dropped too, though Thai or Khmer may mark the end of a word with it.
- The subject, the names and the file names are read by `one_line`, which leaves U+FFFD for an embedding or an override (U+202A to U+202E). What a User sees keeps it; `Message::as_searched` gives the same text without it, so a word split by one is found there as in the body.
- For `crates/delivery`: the extraction takes its place in `ReadMessage::of` (`pipeline.rs`) before `metadata()`, which consumes the message, and before `memory.shrink_to`, so on the thread and in the memory of the reading. What `shrink_to` keeps then has to count the rows.
- For `crates/imap`: `NumberSet::sequence_numbers` drops a number past the last message without a word. The front-end has to answer `BAD` to it first.
- The names of the attachments and the addresses were public already. A message may have as many names as parts, each of `MIME_TEXT_MAX_BYTES`: the row builder has to bound their sum.
- A `Query` (`crates/query`) takes a `UidSet` alone. What a client writes is a `NumberSet`, which only the UIDs of a session turn into one, read as UIDs or as sequence numbers.
- The limits count what is left once a query is simplified, so a chain of `OR` is one list. The number of ranges of a `UidSet` has no limit of its own: the front-end bounds it by what it reads of a command. The length of a text is checked by `crates/search`, which knows what it costs.

- The state of a merge is in the database, beside the index: the deletions that wait and since when, and the segments that hold them. FTS5 has no call that says so, so `crates/search/src/segments.rs` reads its list of segments, whose form does not change between versions.
- The index gathers in memory every place of every word that starts as the last word searched. That grows with the account and with how common the word is: 88 bytes a message were measured for the commonest one, 4.4 MB in 50,000 messages, more than the line of the budget for the temporary storage of SQLite has. A search of a text therefore takes 128 bytes a message of the memory of the deliveries while it runs (`SEARCH_INDEX_BYTES_PER_MESSAGE`).
- `deletemerge` is 0 since the audit of the epic (2026-12-24). FTS5 merged the segments with destroyed messages within the batch that destroyed them, which took up to 2.7 s for 1,000 messages of 300,000. The upkeep takes the words out anyway, within the same time as before.
- The first search of an account that was closed. The search with the most to read, "unseen, since, two words", waited 4,392 times for the disk; it now does 614 times, for 43 MB. On an SSD that takes 150 us for a read and gives 400 MB/s, that was 198 ms. The `latency` tier judges that figure against `SEARCH_DISK_MAX`, and the time with more room; `docs/testing.md` has what it measured since.
- What was cut from it, by what it cost: the date sent was read by going through the whole table of the messages; each leaf of the index went over two pages, since FTS5 did not know of the 32 bytes of the seal; the open went through two indexes of the operation log; and the messages were counted twice. What is left are leaves of the index that are near each other in the file and in no order. A search therefore reads the database by blocks of 64 KiB (`SNAPSHOT_READ_BLOCK_BYTES`), into the memory of the system: `crates/vfs/src/blocks.rs`.
- For pass B, two more errors of `SearchError`. `TextTooLong` is a text of more than 1,024 bytes or 128 words, three characters in a row counting for a word in a header of the index: `NO [LIMIT]`. `NoWord` is a text without a letter or a digit in the body, anywhere, or of one or two characters in a header of the index: a `NO` that says so. In a header of the index such a text of three characters or more is found as a substring, as the RFC has it.
- For pass B: `NOT` of a text names the messages the index does not find it in. One that has it past the first megabyte, or in the middle of a word of its body, is named too. The operator documentation says it.
- A sector that can never be read keeps an account without a search of a text, with an error in the journal every five minutes: the store cannot tell it from a failure that passes.
- A replay leaves the index stale: it is built again from the messages.

## Spec Change Log

- 2026-12-23: the merge of the index is no longer daily for each account with a deletion. Merging rewrites the index of the account, so daily merges would write it all each day for one deleted message. An account is due 7 days after its oldest deletion that waits, or once the deletions pass a tenth of its messages. The daily maintenance of the Deletion rule above is read so: each day it looks at every account, and runs the steps of those that are due. The acceptance criterion on destroyed messages says it, and the threat model and the operator documentation say how long the words may stay.
- 2026-12-23: `secure_delete` is on for each connection. Without it a merge freed the pages that held the words, and left the words in them.
- 2026-12-23: the rows of appended and destroyed messages come with pass A, since both ops exist.
- 2026-12-24: a text without a letter or a digit no longer matches nothing, as the Matching rule above has it. `NOT` of it named every message, one that has it included, for a client to delete. It is found where the index has substrings, and refused elsewhere.
- 2026-12-24: a message whose blob cannot be read gets an empty row, as the Rebuild rule above has it, only when the blob is missing or not authentic. Any other failure may pass: the build stops there, and is tried again every five minutes.
- 2026-12-24: the length of a searched text has a limit, beside those of the Cost rule above. FTS5 opens every segment of the index for each word, so 64 KB of text took more than 1 GB.

## Review Triage Log

Pass A, independent review of 2026-12-24.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | After a replay, no merge ran any more: the words of deleted mail stayed | patch | No table has a first row that only the schema makes |
| 2 | A long searched text took more than 1 GB | patch | A limit on the bytes and words of a text, and memory counted for them |
| 3 | An older build run in the middle of a rebuild left messages out of the index for good | patch | Tables under construction carry a mark that build takes away |
| 4 | A passing read error hid a message from the search for ever | patch | Only a blob that is gone or damaged gets an empty row |
| 5 | One failed step stopped the text search of an account for a day | patch | Tried again every five minutes |
| 6 | The last word of a text was not split as FTS5 does | patch | Its classes of characters, held to FTS5 by a test |
| 7 | A merge could go on for ever on the id of another segment | patch | A segment without deleted messages is another one |

## Design Notes

RFC 3501 6.4.4 asks for substrings. For 50,000 messages with 202 MB of text, words alone take 132 MB, words with trigrams of the headers and attachment names 167 MB (chosen), trigrams of everything 619 MB. So a body is searched by word prefixes, which the operator documentation says.

Measured on the bundled SQLite 3.54.1, synthetic text, no encryption: a one-letter prefix takes 26 MB of memory and 0.2 s, a two-letter one 2 MB, a three-letter one 0.4 MB. Time per SQLite step varies too much for a step count to be the budget; the handler also fires inside FTS5. A plain `INSERT` on an existing rowid keeps the old words, hence `OR REPLACE`.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh kills`, `fuzz`, `latency` -- expected: exit 0
