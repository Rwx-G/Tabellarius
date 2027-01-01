---
title: 'Story 5.3: Accept submissions from Sending identities on ports 465 and 587'
type: 'feature'
created: '2026-12-31'
status: done
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/docs/stories/spec-5-1-manage-sending-identities.md'
  - '{project-root}/docs/stories/spec-5-2-queue-outbound-mail-durably.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Sending identities have credentials and the queue can keep their mail, but no port lets an application in.

**Approach:** `smtp` serves submission with the session code of port 25, under rules of its own: sign in, send as an allowed sender, within the limits. The criteria of story 5.3 in `docs/prd/epics.md` apply, unless a decision below differs.

## Boundaries & Constraints

**Always:**
- **One session code.** Framing, chunks, deadlines, `STARTTLS` and drain are shared. What differs is a policy given by type: port 25 has no state for a signed-in peer. None of its replies changes: `AUTH` stays 502, its parameter 555.
- **Listeners.** `submissions` (465, TLS first) and `submission` (587). TLS as for IMAP, without ALPN: strict policy, and without a valid certificate nobody can sign in.
- **Before TLS**, 587 offers `STARTTLS` alone and takes `EHLO`, `HELO`, `NOOP`, `RSET`, `QUIT` besides. The argument of an `AUTH` is not decoded.
- **EHLO over TLS:** the list of port 25, its `SIZE` too, without `DSN`, whose reports an identity never gets; and `AUTH PLAIN LOGIN` until somebody signed in. The `AUTH` parameter of `MAIL` is taken and forgotten (RFC 4954).
- **Credentials.** `PLAIN` with or without initial response, `LOGIN` for clients that know nothing else. The line limit of `AUTH` derives from the longest login and secret. The fork wipes its buffers, and its `Debug` shows no response. Only a Sending identity is let in: an account gets the refusal of a wrong password until epic 8.
- **Sender.** One allowed sender matches `MAIL FROM`, one matches `From`, not always the same. The null sender is refused. Senders and limits are read once, at `MAIL`.
- **Recipients.** A domain name is needed. In a Hosted domain the directory decides, with the replies of port 25. Two with one `AddressKey` count once.
- **Header.** Only the header is read, up to a limit of its own, which leaves room under `SIGNED_HEADER_BYTES_MAX` for what the release adds. A line in it that is neither a field nor a fold is refused, so that no receiver finds another `From`. `From` is there once, with one mailbox. Taken out: `Bcc`, `Resent-Bcc`, and each `Received` or `X-Originating-IP` that holds the client's address. Added when absent or empty: `Date`, and `Message-ID` in the domain of `From`. The rest stays byte for byte.
- **Line ends.** A bare CR or LF is refused and closes the session, as on port 25, so what leaves has CRLF alone. A last line without its end gets one.
- **Trace.** One `Received`: mail host, `ESMTPSA` or `UTF8SMTPSA`, id, TLS, date; neither address nor `EHLO` name.
- **Limits.** `queue` counts recipients, local ones too, over the last minute, hour and day, rolling, so that no period has more than the limit. Memory decides, under one lock for the three; a journal table of `queue.db` keeps the counts by minute, pruned after a day, and is read before a listener opens. A kill loses the last second at most.
- **What counts.** `DATA`, or the first chunk, looks and takes nothing. `Submissions::submit` takes the places when it asks whether it may store, gives them back if nothing was stored, and keeps them when it cannot know. It takes no mail of an identity without them. A refused message counts nothing.
- **End of the grant.** No command starts any more: `421`, and a message still coming in is given up. One handed over gets its answer.
- **Bounds**, in `types::limits`: 64 connections, 20 per address or network; not signed in, 32 and 10; 20 sessions per identity; 1 minute to sign in, 5 failed sign-ins; otherwise those of port 25. Each has its event.
- **Successful sign-ins of an identity** are limited apart from those of an account (300, then one a second, for a login and network): an application may open one connection per message, and is held by its own limits, not by that one. The bound is derived from the largest rate an identity can have, or the documentation says what it allows.
- **Memory.** The peak of NFR-2 has under 1 MB left: the largest value of `smtp.inbound.max_message_size` goes from 150 to 128 MB, which frees 66 MB for these sessions, the headers read at once and the turns of 5.2. The counts have a line in `MEMORY_BUDGET`.
- **Logs and metrics.** One line for each message, with the id of the identity; no address or name. Refusals are counted by reason and limit.

**Never:**
- Suspension, server ceiling, spam check, submission by accounts (epic 8); Suppression lists (5.10); signatures (5.5b), return path (5.9b), List headers (5.12).
- Another mechanism, a setting that opens the relay or keeps the client's address, a new dependency.

## I/O & Edge-Case Matrix

Checks come in this order; the first that fails answers.

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Too many connections | 587 / 465 | `421 4.7.0` / closed without a handshake | counted |
| Before TLS on 587 | `AUTH` / `MAIL` | `538 5.7.11` / `530 5.7.0` | N/A |
| Injection | bytes after `STARTTLS` | `554 5.5.1`, closed; none run | counted |
| Not signed in | `MAIL`, `RCPT`, `DATA`, `BDAT` | `530 5.7.0` | a chunk is read |
| Sign in | right secret | `235 2.7.0` | twice, or in a transaction: `503 5.5.1` |
| Sign in | wrong, unknown, account, other source, suspended | `535 5.7.8`, not told apart | after 5: `421 4.7.0` |
| Sign in | limited / store fails / 21st session | `454 4.7.0`, with the wait if limited | N/A |
| Sign in | other mechanism / bad base64 / `*` / too long | `504 5.5.4` / `501 5.5.2` / `501 5.7.0` / `500 5.5.6` | N/A |
| `MAIL` | too large / sender not allowed, null | `552 5.3.4` / `550 5.7.1` | names the reason |
| `RCPT` | address literal, no domain / unknown Hosted one | `550 5.1.2` / `550 5.1.1` | N/A |
| `RCPT` | not hosted, while sending is off (5.4a) | `451 4.3.2` | N/A |
| `RCPT` | past the recipients of a message | `452 4.5.3`, names the limit | those taken stay |
| `DATA` | more recipients than a minute, hour or day allows | `554 5.5.3`, names the limit | for good |
| `DATA` | no room now | `451 4.7.1`, names the limit | N/A |
| End of data | header malformed; `From` absent, repeated, several mailboxes | `554 5.6.0` | names the reason |
| End of data | `From` not allowed / limit reached meanwhile | `550 5.7.1` / `451 4.7.1` | N/A |
| End of data | stored / not stored | `250 2.0.0` with the id / `451 4.3.0` | N/A |
| Two sessions, one place left | same moment | one `250`, one `451` | N/A |
| Restart, clock set back | limit reached | still reached; a count from the future is of now | N/A |

</frozen-after-approval>

## Code Map

- `crates/smtp/src/`: `session.rs`, `connection.rs` (to split), `extension.rs` (the table, one for each policy), `incoming.rs`, `trace.rs`, `reply.rs`, `server.rs` `Site`, `Event`
- `third_party/smtp-proto-tab/src/request/receiver.rs`, `parser.rs` `AUTH`: a plain `Vec`, copied by `into_owned`
- `crates/imap/src/credential.rs` the reading of `PLAIN`; no edge allows sharing it. `crates/tabellarius/src/imap.rs`, `inbound.rs`: `Admission`, `TlsProof`, drain
- `crates/tabellarius/src/listeners.rs` `Protocol::ALL`; `metrics.rs`; `crates/tls/src/server.rs` `Serves`
- `crates/mime/src/described.rs` `fields` drops what is no field: here that is a refusal; `address_entries`
- `crates/store/src/journal.rs` group commit each second
- `crates/types/src/limits.rs` the assertion after `INBOUND_DELIVERIES_BYTES`; `crates/smtp/tests/memory.rs`

## Tasks & Acceptance

**Execution:**
- [x] `crates/smtp` -- the split, in a commit of its own that changes no test of port 25
- [x] `third_party/smtp-proto-tab` -- wiped lines, a response read as a line, `README.md`
- [x] `crates/types`, `crates/tls` -- limits, budget, `Serves::Submission`
- [x] `crates/mime` -- the header of a message to send: its `From`, what to leave out, what to add
- [x] `crates/queue`, `crates/delivery` -- counts, journal table with its lifecycle, places required by `submit`
- [x] `crates/smtp` -- the submission policy
- [x] `crates/tabellarius` -- listeners, wiring, metrics, drain; `dist/tabellarius.toml` (the unit needs no change)
- [x] tests -- each row; every event, extension and limit iterated; the smuggling table and any cut of the stream on both policies; counts against a model; memory of a full session
- [x] `fuzz` -- `smtp_submission`; `outgoing_header`: what is written is read again by `mime` with one `From`, the one checked, and no `Bcc`
- [x] `scripts/check.sh` -- `burst` and `sign-ins` with an identity that submits meanwhile; `kills` with submissions
- [x] `tests/e2e` -- `smoke`: curl on both ports, to a local account, read back over IMAP; `LOGIN`; revocation in a session
- [x] spine AD-13 and AD-15, `docs/testing.md`, `docs/operations/interim-host.md`, `docs/security/threat-model.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given the burst or the flood of NFR-2 on two cores, when an identity submits, then each answer comes within 1 second of the end of its message
- Given a kill at any moment, when the server is back, then each message that got `250` is there once, and the limits lack one second of counts at most
- Given each way to have no session signed in, when mail for outside is offered on any port, then none is taken
- Given the logs, the data directory and the messages of the e2e run, when searched, then no secret is found, nor the client's address in a message

## Implementation Notes

**Where things are.** `smtp`: `session.rs` is the session of every listener, generic over `Policy`; `inbound.rs` is the policy of port 25, `submission.rs` and `submission/` that of 465 and 587, which ask the binary through `SubmissionSite`. `queue/sending_counts.rs` has the counts, `delivery::Submissions::submit` takes the places, `mime/outgoing.rs` reads and writes the header. `tabellarius/submission.rs` ties them together.

**Choices.**

- *Ends of a grant.* The session asks the access before each command and waits for its end beside each read. A message that was handed over no longer looks at it.
- *An account* is refused by `auth` (`Protocol::serves_accounts`), at the cost of a wrong secret and as a failure of the journal, even with an App password of the scope `submission`. Epic 8 opens it there.
- *The header* is written before the text, and the text is read from the spool behind it. No message is copied to change its header. The headers of all the sessions share `OUTGOING_HEADERS_BYTES`; one that finds no room waits.
- *Successful sign-ins of an identity* have a limit of their own, derived from the largest rate an identity can have (`SIGN_IN_IDENTITY_SUCCESSES_BURST`).
- *The counts in memory* are in slices of 5 seconds, 1 minute and 1 hour. Places that come back late are given back to the slice they were taken in.
- *`sign_in.rs`* holds the exchange of `AUTH`, no secret.

**The memory of a session.** `submission_memory.rs` measured 250,429 bytes for a full session: the chunk of a spool file that waits to be sealed, a handshake message that does not end, and the envelope. `SUBMISSION_SESSION_BYTES` leaves some 15 percent above it.

**A gap that stays.** The rows of the counts are deleted by `Store::prune_time_unix_ms`, which does not believe a clock that jumps ahead. What a start reads goes by the clock alone: after a jump ahead, the counts of the day before are too old, and the limits start again. Rows dated later than the clock are brought back to the present minute, so a clock that is corrected after such a start counts them in full for a day more at most.

**For later stories.** Mail for other servers leaves through the worker of 5.4b, unsigned until 5.5b. The return path is the envelope sender until 5.9b.

## Spec Change Log

| Date | Change | Why |
|------|--------|-----|
| 2027-01-01 | **Memory** (frozen, approved): the largest value of `smtp.inbound.max_message_size` is 128 MB, not 140; the default stays. A session has 288 KiB. | a full session holds four times what was reserved for it, and the transactions of 5.4b need room in the same peak |
| 2027-01-01 | Beside the burst and the flood, the 95th percentile of the answers is within a second, not each answer | a hosted runner stops for a second now and then, which says nothing about the server |

## Review Triage Log

## Design Notes

**Asked of 5.2.** Its spec has most of it: turns of its own, the `Received` lines apart from the text, `may_be_stored`. Three things are assumed besides. The text may be a new header followed by a part of the spool, read again from its start. `SubmitError` tells a commit whose outcome is unknown from one that stored nothing. The envelope says whether the text has 8-bit bytes, for 5.4. The lifetime is that of the identity, and no TLS requirement is asked.

**Choices the documents leave open.** `LOGIN` is there for the mail client of .NET, which has no `PLAIN`. The excess past the recipients of a message is asked for again, as RFC 5321 has it, so a relay splits its mail; a window refuses the message whole, or an application would take a part for all. `Sender` is not checked: FR-38 binds the envelope and `From`.

**Rolling windows.** Slices of 5 seconds, 1 minute and 1 hour: a place comes back up to one slice late, never early. After a restart, a minute read back counts as its last slice.

**Order.** After 5.1, 5.2 and 5.4a, whose state of `outbound.sending` the binary hands to the session.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh audit`, `fuzz`, `kills`, `burst`, `sign-ins` -- expected: exit 0
- `sh tests/e2e/run.sh smoke`, `mail` -- expected: exit 0

## Review Triage Log

Two independent reviews of 2027-01-01, one of security (S), one of the rest (R).

| # | Finding | Verdict | What is done |
|---|---|---|---|
| S1 | A `From` with a second address outside the brackets, or a quote or comment without an end, passes as the address of the identity while other readers show the other | patch, high | `names_only`: the one mailbox and comments, nothing else. The reader of incoming mail stays lenient |
| S2 | `Authentication-Results` of the application reaches local copies as if the server had written it | patch, high | Every one is left out, whomever it names. Process test to a local account |
| S3 | The target of the header checks the reader with the same reader | patch | The `From` is looked at once more by a scan of its own. It found two more at once, both refused now and among the seeds: a control character as a blank, and a quoted text that touches an address |
| S4 | The target of the session does not look for the client in the text | patch | Address and name in the text, `Resent-Bcc`, and the same bytes without a sign-in: nothing is queued |
| S5 | "The buffers that held a secret are wiped" says more than is so | patch | Those of the session |
| S6 | A test of the sign-in passes over what it lists | patch | Always compared |
| S7 | A clock that jumps ahead before a restart frees the limits | documented | Threat model |
| R1 | A recipient that disappears during the upload has the message refused for good for all | patch | `451 4.1.1`; `RCPT` refuses the one when the message comes again |
| R2 | A long session is closed for the stale recipients of many messages | patch | No such limit for a client that signed in, `Policy::REFUSED_RECIPIENTS`: nothing is counted that would have to start again, and a suppressed recipient (5.10) costs nothing. The wait of the guesses holds, as do the commands of a transaction |
| R3 | Three waits of five minutes each, for a client that waits ten | patch | One deadline from the end of the message, `Submission::given_up_at`. The assertion on `SMTP_DELIVERY_TIMEOUT` holds for both ports |
| R4 | The counts are to be pruned by the time of the store | patch | `SendingCounts::prune` reads it itself. The gap of a start is in the notes |
| R5 | The log says "not stored" of what may be stored | patch | A text of its own |
| R6 | The documents promise that all that tells the host is taken out | patch | The fields, and the address they have to contain |
| R7, R9 | The wait after unknown recipients, and a comma in a name, are said nowhere | patch | `interim-host.md` |
| R8 | A session whose access ends says `421` of a message that is refused for good | patch | The refusal first, then `421` |
| - | The memory reserved for a session is 5 percent above what was measured | patch | 288 KiB |
