---
title: 'Story 5.11: Search the Delivery history and read a decoded Delivery record'
type: 'feature'
created: '2026-12-31'
status: 'ready-for-dev'
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-5-2-queue-outbound-mail-durably.md'
  - '{project-root}/docs/stories/spec-5-4b-deliver-queued-mail-to-remote-servers.md'
  - '{project-root}/docs/stories/spec-5-10-classify-bounces-and-suppress.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The server records what became of each message, and nobody can read it. The answer of a remote server says little to who does not know its codes.

**Approach:** Two routes of `admin`, and the commands on them, search the Delivery records and open one. The table of known answers begun in 5.10 gives a cause in plain language, from a catalog that Rust reads now and the console of epic 11 reuses. The criteria of story 5.11 in `docs/prd/epics.md` apply.

## Boundaries & Constraints

**Always:**
- **Commands.** `tabellarius admin delivery search` and `delivery show <id>`, on `/api/v1/admin/delivery-records`. The search is a body, so no address is in a path.
- **Filters,** all optional, all must agree: identity, recipient, since (included), until (excluded), status. Times are those of the submission, in UTC. The status is the present one; its values come from the enum of `queue`.
- **Identity.** The API takes its id. The command takes a name, or `--identity-id` for a deleted one, whose records stay and are shown with the id alone.
- **Recipient.** One whole address, compared by `AddressKey`. A text without a key is refused, and the refusal does not repeat it. The list shows the address as submitted.
- **Order and pages.** Latest submission first, then highest id; `next` holds that pair. 50 rows a page. A page reads a bounded number of rows, so it may be empty and have a `next`: the command goes on by itself. A record submitted meanwhile moves no later page.
- **Indexes.** Recipient, identity, and neither, each with time and id. The most selective filter given leads, recipient first; the others are checked on the rows read. No search reads the whole table.
- **Record.** Identity, sender, recipient, size, the id the application got with its `250`, status, then events and attempts in one sequence by time. An attempt shows host, address, source address, TLS version and group, policy (DANE, MTA-STS or none), classical or plaintext fallback, raw answer, cause. An event whose attempt was lost in a kill says that its details are missing.
- **Suppression.** Looked up when the record is opened: whether the recipient is on the list of that identity now, the cause or the answer that put it there, the expiry if it has one, the command that removes it.
- **Audit.** Every search and every record opened is recorded before anything is served, as the rejection log does it: the first page, each page with rows, the last. The entry names the identity if one was given, or the record, by id; never the recipient. If it is not recorded, nothing is shown.
- **Decode table:** that of 5.10, in `queue`; no other place knows an answer. It gets its other rows, a reply class or a range where a code was, and words only where the code alone does not decide. Its cause becomes a message code. The first row that matches wins; a test refuses a row that an earlier one hides.
- **No invented cause.** Without a row: the raw answer alone, for a known receiver too. A code that its receiver uses for several things has rows with words, and no row without. A cause never repeats text of the answer.
- **Which host.** The one the attempt spoke to. For a bounce that came later, the one the report names; the cause then says "according to the report".
- **Our own outcomes,** the closed enum of 5.4b as the later stories left it, and an expiry have a message code each: there the cause is ours.
- **When.** Decoded on reading, never stored: a better table explains old records too. The API gives code and parameters; who shows them makes the sentence.
- **Catalog.** `crates/types/catalog/en.json`, in the format of `frontend/ui/src/catalog.ts`. A closed enum of `types` has the message codes with their parameters; the build reads the file, so the server parses none. Tests hold both ways: each code has its sentence with exactly its parameters, each sentence its code. A test of `frontend/ui` reads the same file.
- **Untrusted text.** Answers, host names and addresses are shown with control and direction characters escaped.
- **Privacy.** Addresses go to the standard output alone. No log, error, metric or audit entry of this story has a recipient, a sender or an answer.

**Never:**
- Records of Users and system mail, deletion from the queue (8.6); a page (epic 11); French (11.1).
- Search by subject, by part of an address or in answers. The subject is not stored.
- A change of what suppresses (5.10): only the cause "rate" counts there, and a new row with that cause can only prevent a suppression.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| No filter | several identities | all records, latest first | N/A |
| Recipient | `"User01"@EXAMPLE.net` | records of `user01@example.net` | N/A |
| Recipient | `user01+a@example.net` | that tag alone | N/A |
| Bad filter | no address, unknown status, since after until, unknown name | nothing read | the reason |
| Rare status | many records of others | found, over several pages | N/A |
| Same moment | 120 records of one millisecond | each once over the pages | N/A |
| Pruned | between list and `show` | N/A | "no such record" |
| Gmail | `421 4.7.28` | rate limit | N/A |
| Gmail | `4.7.0` with "TLS required"; with other words | TLS required; raw alone | N/A |
| Microsoft | `5.7.511`; `5.7.606` | sending address blocked | N/A |
| Unknown host | `421 4.7.28` from `mx.example.net` | raw alone | N/A |
| Lookalike | `mx.notgoogle.com` | raw alone | N/A |
| Hostile answer | escape sequences | escaped | N/A |
| Bounced after delivery | report with an answer | both events, status bounced | N/A |
| Suppressed at RCPT | a record without a message | reason, expiry, how to remove | N/A |
| Audit log refuses | any search | N/A | nothing shown |

</frozen-after-approval>

## Code Map

- `crates/admin/src/spam.rs` `rejections`, `crates/spam/src/rejections.rs`: the model of search, cursor, bounded reads and audit; `crates/types/src/limits.rs` `REJECTIONS_PER_PAGE`, `ADMIN_REPLY_MAX_BYTES`
- `crates/tabellarius/src/`: `command_line.rs` `RejectionOptions`, `moment`; `admin_client.rs` `spam_rejections`
- `crates/audit/src/lib.rs` `Action`, `Target`; `crates/types/src/address_key.rs`; `crates/types/build.rs`
- `crates/queue` tables and `delivery_record` of 5.2, attempts of 5.4b; `crates/identity` Suppression list of 5.10
- `frontend/ui/src/catalog.ts`, `frontend/ui/tests/catalog.test.ts`; `frontend/admin/src/en.json` stays as it is

## Tasks & Acceptance

**Execution:**
- [ ] `crates/types` -- first, in a commit of its own that 5.12 uses: catalog, message codes, build step (`serde_json` of the workspace as build dependency); limits
- [ ] `frontend/ui` -- the test on the shared file
- [ ] `crates/queue` -- search, whole record, the rows of the decode table
- [ ] `crates/audit` -- actions and target
- [ ] `crates/admin`, `crates/tabellarius` -- routes, commands
- [ ] tests -- each row of the matrix; each row of the decode table by an answer made from it; the query plan of every combination of filters; pages against a simple model, with inserts and prunes meanwhile; a page and the longest record fit the reply
- [ ] `docs/operations/delivery-history.md` -- how to search and read; its table of answers is written from the constant, and a test compares them
- [ ] `docs/security/threat-model.md`, `CHANGELOG.md`, spine AD-18 and AD-25

**Acceptance Criteria:**
- Given 1,000,000 records, when any filter is used, then a page comes within 1 second
- Given a record of each policy and fallback of 5.6 to 5.8, when it is opened, then it says which was used
- Given the logs and the audit log of the e2e run at the default level, when searched for its recipients, then none is found

## Implementation Notes

## Spec Change Log

## Review Triage Log

## Design Notes

**Sources of the table,** to read again when writing it: "Gmail SMTP errors and codes" (knowledge.workspace.google.com) and "Email nondelivery reports in Exchange Online" (learn.microsoft.com). Start with rate limits, blocked addresses, unauthenticated senders (SPF, DKIM, DMARC), TLS required, reverse DNS, full and unknown mailboxes. Gmail gives several meanings to 4.7.0, 5.7.1 and 5.2.1, so those need words; the rate of 5.2.1 is there since 5.10.

**Assumed of the others:**
- 5.2: the three indexes on `delivery_records` from the start, since a table is not altered later; `recipient_key` is the text of `AddressKey`.
- 5.4b, 5.6 to 5.8: each attempt row has the fields shown above in its `detail`, is named by `DeliveryId`, try and number, and lives as long as its record; an event names its try. Kept answers are cut to a limit of `types::limits`.
- 5.9: the event of a late bounce has the host the report names.
- 5.10: a read of one suppression by identity and `AddressKey`, with cause, answer and expiry. A cause here may be finer than a class there, never against it: a test compares the two tables.

**Audit of all searches.** AD-18 asks for it; FR-43 asks for those of Users alone. One rule is simpler, and 8.6 inherits it.

**For 8.4 and 15.17:** the decoder is in `queue`, which `smtp`, `delivery` and `admin` may use.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh tests/e2e/run.sh smoke`, `mail` -- expected: exit 0
