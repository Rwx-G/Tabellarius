---
title: 'Story 4.3: Keep Known correspondents and protect their mail'
type: 'feature'
created: '2026-12-25'
status: 'done'
route: 'dispatch'
review_loop_iteration: 2
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/docs/stories/spec-4-1-score-every-message-and-decide-inbox-junk-or-refusal.md'
  - '{project-root}/.claude/rules/rust.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The filter knows nobody. Mail of a friend is scored as that of a stranger, and can be refused or go to Junk.

**Approach:** The crate `pim` keeps the address books of an account, of which one exists now: Collected recipients. `spam` asks it about the author of each message, and protects the mail when the author is known and authentication proves it. Every criterion of story 4.3 in `docs/prd/epics.md` applies, as read under Design Notes.

## Boundaries & Constraints

**Always:**
- **Three op-logged tables** in each `account.db`, owned by `pim`:
  - `address_books`: id, role (unique, null for a book the User makes). The first record creates the collected one.
  - `contacts`: id, book, name, time added, `changed_seq` (the `seq` of the last change of what a client would see).
  - `contact_addresses`: key (address, contact), the address as first written, `vouched_seq`, `junked_seq`.
- **Known** means: one row of the address has `vouched_seq > junked_seq`. It is one indexed read, over every book.
- **Two ops**, all idempotent, each with a golden fixture:
  - `RecordRecipients`: adds the addresses the collected book lacks, and sets `vouched_seq` to its own `seq` in that book. A name fills an empty one and never replaces one. A second record changes no `changed_seq`, unless it fills a name.
  - `DemoteAddress { address, moved_seq }`: raises `junked_seq` to the `seq` of the Junk move, in every book. It deletes nothing, and does nothing for an address in no book.
- **An address** is compared by a key made before the op and kept in it: the domain as `DomainName::parse_typed` reads it (lowercase, A-labels), the local part without its quotes and with ASCII in lowercase. Tags and dots count. Other characters are compared as they are.
- **What has no key** (an address literal, a domain of one label, no domain) is skipped by a record, which never fails for it, and is never known.
- **The author** is the one mailbox of the one `From`, given by one function, `spam::author`, which 4.2 uses too. There is none with several mailboxes, a repeated `From`, no valid address, or a header not read to its end. `Sender`, `Reply-To`, the envelope and the display name are never read for this.
- **Standing** of a message for an account: not known, or known with the proof of its author: aligned (by SPF, DKIM or both), not aligned, undetermined. Only "known and aligned" protects.
- **The standing is asked for each copy**, before the account layers, which can read it (4.10), and is kept in the verdict record whatever the decision.
- **Before a refusal for the score**, the accounts are asked only when the proof is aligned or undetermined. A forged flood opens no `account.db`.
- **Undetermined and known**, or a book that cannot be read: not refused, and Junk from the threshold on, as 4.1 does when the `Protection` cannot answer.
- **Who adds:** one pure function of `delivery`, `(OutgoingOrigin, is_automatic) -> bool`, matched without a wildcard. Only a submission by a User that is not automatic adds. Automatic means `Auto-Submitted` other than `no`, a null envelope sender, or a `multipart/report`.
- **What is added:** the envelope recipients as the User gave them, before any Alias is resolved, with the names `To` and `Cc` give them.
- Every limit is in `types::limits`: recipients in one op, bytes of a name and of an address. No text of an entry in a log or a `Debug` form.

**Never:**
- A copy of the books in `spam`; a cache; a dependency new to the workspace; a table, column or op only epic 6 or 10 would use; a command that adds, lists or removes entries; an op that deletes one.
- A protection from an ARC chain, a `List-Id`, or a sender in a Hosted domain as such.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Known, aligned, score 40 | one of two accounts knows the author | accepted: Inbox for that one, Junk for the other | N/A |
| Known, aligned, hard signal | any `HardSignal` | refused, or Junk where refusals are withheld | N/A |
| Known, not aligned, score 7 | forged | Junk; the record says known, not aligned | N/A |
| Own address or a Hosted domain, forged | in the book or not | not aligned, so no protection | N/A |
| Two mailboxes in `From`, one known | aligned | no author, no protection | N/A |
| `Reply-To: friend` | author unknown | no protection | N/A |
| `Alice@EXAMPLE.org`, then `alice@example.org` | recorded, then author | known | N/A |
| `alice+x@`, then `alice@` | recorded, then author | not known | N/A |
| Junk move at 12, record at 14, demotion applied last | the learner is late | known | N/A |
| Read receipt sent by a client of the User | `multipart/report` | nothing added | N/A |
| Account of an older build | no `pim` table | tables created at open; nobody known; records work | N/A |
| Books cannot be read | score 16 | accepted, Junk, failure counted | standing kept as "could not be told" |

</frozen-after-approval>

## Code Map

- `crates/spam/src/layer.rs:90` `Protection`, which answers a `bool`; `filter.rs:223` `judge_account`, which asks it only from the threshold on; `:278` `protects`
- `crates/spam/src/findings.rs:135` `ServerReport`; `record.rs:55` `VerdictV1`, `:181` `FindingsV1`
- `crates/tabellarius/src/spam.rs:23` `server_layers`; `supervisor.rs:390`; `registry.rs` the families
- `crates/search/src/family.rs` a family of `account.db` outside `store`; `crates/store/src/ops.rs` `Table`, `Variant`
- `crates/types/src/address.rs` `unquoted`; `host.rs:84` `parse_typed`; `family.rs` the ids; `lifecycle.rs`
- `crates/mime/src/message.rs:22` `from`, `repeated`, `stopped_by`; `header_texts.rs` for `Auto-Submitted`
- `crates/tabellarius/src/replay_tests.rs` the generator; `crates/delivery/tests/older_account.rs`, `judged.rs`
- `crates/tabellarius/src/spam_reports.rs:36`, `crates/admin/src/spam.rs:88` what `explain` shows

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- `FamilyId::PIM`, ids of books and contacts, limits
- [x] `crates/pim` -- the family, the address key, `is_known`, functions that return ops for the batch of a caller; lifecycle: `Identity`, kept while the account exists, deleted with it, residue in the op log; it says that epic 10 adds the deletion of one entry
- [x] `crates/spam` -- `author`, `AuthorProof`, `ServerReport::author_proof`, `Standing` as the answer of `Protection`, `KnownCorrespondents` over `pim`; both records extended
- [x] `crates/delivery` -- `OutgoingOrigin`, the pure function, and the ops for a composed message
- [x] `crates/tabellarius`, `crates/admin` -- family registered, protection in service, one line of `explain` for the standing, without the address
- [x] golden fixtures, `registered-ids.txt`, replay generator, property test of the two ops in any order against a model
- [x] spine AD-4 (the three tables), epics 6.4 and 4.12 (Design Notes), `docs/testing.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given each value of `OutgoingOrigin::ALL`, automatic or not, when the function decides, then only a User submission that is not automatic adds
- Given a message composed through that function and committed to an account, when an answer with an aligned proof and a refusable score arrives through a real socket, then it is in the Inbox
- Given a score from the refusal threshold on and a proof that is not aligned, when 100 recipients are judged, then no `account.db` was opened to decide the refusal
- Given a record for several accounts written before a restart, when the copies are made, then the proof is the one of the record
- Given 50,000 entries, when an address is looked up, then the query plan uses the index and no scan
- Given a deleted account, nothing of its books is left in its store

## Design Notes

**What 4.2 gives.** One call for each message, `ServerReport::author_proof(AuthorProof)`, about the domain of `spam::author`:
- *Aligned* `{ spf, dkim }`, one of them at least: that identity passed, and its domain aligns with the `From` domain in the mode the DMARC record asks.
- *No DMARC record:* RFC 9989, section 4.10.2, makes the `From` domain its own Organizational Domain when the walk finds nothing above it. SPF and DKIM are judged all the same, by that rule.
- *Undetermined:* nothing passed, and an identity that would align had a temporary error, or the alignment itself needed a lookup that failed.
- *Not aligned:* the rest, a trusted ARC chain and the `List-Id` exception included. They lift a refusal and prove nothing.
- SPF is that of the original client behind a Trusted relay. When the relay does not name it, SPF cannot be evaluated: undetermined, unless DKIM aligns. A DKIM signature whose `l=` leaves out a part of the body does not count.

No report, or a layer not evaluated, is *undetermined*. Until 4.2 lands, tests give the proof with a layer of their own.

**The records.** The proof has to be in the findings, for copies are made later, and the standing in the verdict. 4.2 adds its results to the same two records. No build outside of this epic wrote their format 1, so both stories change it in place, with its fixtures, and the epic ships one format.

**Why two sequence numbers.** The learner of 4.12 runs after the fact. Comparing the `seq` of the last act of the User with that of the move gives the same state in any order. A User's own contact is never deleted by a Junk move, and writing again restores the status, as the glossary has it.

**What epics 6 and 10 add.** Columns with a null default (the sealed vCard, its UID and resource name, the name and colour of a book) and their own ops. `changed_seq` is here now since no later build could find it again. Story 6.4 plans a derived table of contact addresses; its op can carry the addresses instead, into `contact_addresses`, since `apply` reads no blob and a builder would have to read them all. Nothing writes `changelog` before epic 10, where sync tokens start. The import of Sent (6.5) needs an op of its own, which adds but never vouches again for an entry that exists: a second run would undo Junk moves.

**Address identity.** A key that joins too much protects a stranger; one that joins too little only loses a bonus. Hence no tag and no dot is folded.

**Names.** One line, cut to its limit, as the client of the User wrote it: 4.10 needs it to find impersonation, and brings its own index if it needs one.

**Who may still get protection.** A stranger the User answered, until the first Junk move; a list the User wrote to that rewrites `From` to its own address; a client of the mail provider of a friend, where that provider lets it pass aligned SPF; a stolen mailbox. Hard signals stop the known bad in each.

**What is visible.** `explain` tells the standing, and its reading is audited already. No command lists entries: they are the contacts of a User, whose editing is story 10.6, and no released path writes one before submission exists. The protection is in service at once, and finds nobody until then. So the Shadow report has no Known correspondent either before the import of epic 6.

**Criteria read otherwise than written:**
- *Deferral.* It is lifted only for an author who is proved. An undetermined one is spared the refusal by score alone: to come again later costs a friend little, and a forger the most.
- *An account that does not answer.* Its own failure never sends the mail of a proven author to Junk at once: the copy of a record is made later (`SPAM_STANDING_RECORD_WAIT_MAX`), a direct delivery is a temporary failure (`SPAM_STANDING_SENDER_WAIT_MAX`, for each account). Both count from the first silence, in memory, so a restart begins them again. A silence ends when the books are read for a message, which the standing `no-author` is no sign of, or when nobody met it for `SPAM_STANDING_FORGOTTEN_AFTER`. A sender that waits longer than that between two tries is not filed before the account answers: its own queue is the bound. The mail of others waits `SPAM_STANDING_TIME` at most.
- *Retention.* The book of the Collected recipients keeps `PIM_COLLECTED_MAX` contacts, and those the User has not written to for the longest time leave. The review asked for it, so `RecordRecipients` does delete, in that book alone. "Until the User deletes the entry" waits for epic 10, which brings that op and its hook. Until then an entry goes with its account. `DemoteAddress` is here, for 4.12.
- *Story 4.12, demotion.* As written, a User who moves a forged message to Junk takes the status from the friend it imitates. 4.12 demotes only when the record of the message says that the author was aligned. The record kept here lets it.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh kills`, `throughput`, `memory` -- expected: exit 0
- `sh tests/e2e/run.sh` -- expected: exit 0

## Review Triage Log

Two independent reviews of 2026-12-25. The second one read the retries alone: nothing is lost, delivered twice or left in clear.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1-M1 | A friend whom nothing proves passes a deferral | patch | A deferral is lifted for an aligned author alone |
| 1-M2 | A busy account sends a proven friend to Junk, and holds the mail of strangers | patch | The copy comes again for a bounded time, then goes to Junk with the cause; the first question is short |
| 1-M3 | No test holds the protection against a forged message below the refusal score | patch | Every proof in a unit test, and over a socket |
| 1-L1, L2 | The `author` line is not tested; waits of the inbound tests have no bound | patch | Tested; bounded |
| 1-L3 | The book of the Collected recipients grows for ever | patch | `PIM_COLLECTED_MAX`, held by the op |
| 1-L4, L5, L7 | Rules for later stories | plan | Lines in stories 4.12, 6.4 and 12.5 |
| 1-L6 | The change log promises too much | patch | Corrected |
| 2-1 | A message without an author the books can hold ends a silence | patch | The standing `no-author`: the protection says that it read no book |
| 2-2 | One old silence takes the whole wait from the next one | patch | The last time a silence was met is kept too, and it is forgotten after `SPAM_STANDING_FORGOTTEN_AFTER` |
| 2-3 | A record older than its wait is not waited for | patch | One state for both paths, where a record counts from its first silence in this run |
| 2-4 | No test holds that the friend is told to come again, nor what ends a silence | patch | A socket test; the mail that ends none, against real books |
