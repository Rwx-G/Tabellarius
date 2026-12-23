---
title: 'Story 2.10, part 2: Accept mail on port 25 and acknowledge it only once stored'
type: 'feature'
created: '2026-12-22'
status: 'in-progress'
baseline_commit: 'a6f39ea'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The server has a parser of SMTP and accounts to fill, and nothing listens on port 25.

**Approach:** Add the crate `smtp`: a session that speaks SMTP over any byte stream, the spool that holds a message too large for memory, and the listener. `250` after the end of data is sent only once the delivery says that the message is on stable storage.

## Boundaries & Constraints

**Always:**
- **Session:** a state machine over a byte stream, tested without a socket, that uses `smtp-proto-tab` as its README asks: close after `InvalidFraming` and `InvalidChunk`, go on after any other error, read the chunk of a refused `BDAT` to its end, a new receiver for each message. The order of commands is that of RFC 5321, section 4.1.4. Pipelined commands are answered in order, and replies are written together where RFC 2920 has them so.
- **EHLO:** `SIZE` with the maximum in force, `PIPELINING`, `8BITMIME`, `SMTPUTF8`, `CHUNKING`, `DSN`, `ENHANCEDSTATUSCODES`; never `AUTH`, nor `STARTTLS` before story 2.11. What is offered is derived from one list, which also gives the length a command line may have.
- **No relay:** a recipient is taken only when `directory` resolves it to an account that is not closed. Nothing else, no setting, no empty or damaged directory, no error, leads to a `250` for a recipient. `VRFY` and `EXPN` tell nothing.
- **Recipients:** `NotLocal` a permanent relaying-denied reply, `Unknown` `550 5.1.1`, all accounts closed `550 5.2.1`, `NoPostmaster` a temporary refusal, suspended accepted. `RCPT TO:<postmaster>` without a domain is that of the domain of the mail host when it is hosted, else of the first Hosted domain in order; with no Hosted domain, a temporary refusal. Past the limit of recipients (100) `452 4.5.3`, and those accepted stay. How many refused recipients a session may name is bounded: guessing addresses costs the guesser its connection.
- **Several accounts:** until story 2.12, recipients that lead to more than one account are answered `452 4.5.3` from the second on, so that the sender sends the message again for them; an Alias of several accounts gets a temporary refusal. Nobody loses a copy, and nobody gets two. An account named by several recipients of one transaction gets one.
- **Size:** `smtp.inbound.max_message_size` (50 MB, from 1 MB up to a bound of `types::limits` that the memory and the disk of a delivery allow), read at each `MAIL`. A larger `SIZE` is refused at `MAIL FROM`, a larger message with `552` once its end is read, and nothing is stored. The server stops keeping a message it will refuse. What it still reads of it is bounded; past that it answers and closes.
- **Parameters:** `BODY=BINARYMIME` is refused. An address that is not ASCII needs `SMTPUTF8`. `RET`, `ENVID`, `NOTIFY` and `ORCPT` are parsed, bounded, and go with the message to the delivery; nothing reports in this epic. An unknown parameter is `555`.
- **Bytes:** the message is stored as it came, with a `Received` header the server builds: the name in `EHLO`, the address of the peer, its own name, the transport (`SMTP`, `ESMTP`, `UTF8SMTP`; plain text), an id, and the date. What the peer said in it can neither add a line nor pass for what the server found. `Received` headers past a limit (100) mean a loop: `554 5.4.6`.
- **Spool:** what is received is held in memory up to a budget for the whole server and a share for each session, then goes to a file in `spool/`, sealed under a key made at the start and never stored. The file is gone when the transaction ends, whatever its end, and the start removes what a kill left before any listener opens. A full disk is `452 4.3.1`, and the session goes on.
- **Budget:** what the sessions, the messages in memory and the deliveries in progress may hold is part of the budget `types::limits` checks at compile time.
- **Limits:** connections in all and from one address, the time for a command and for data, the length of a line, the number of commands without a transaction, each in `types::limits`. A slow peer holds no lock and no thread. The caps and the drain are made so that story 2.11 only has to complete them.
- **Failures:** a panic while a message is processed ends that connection, with a `421` when possible, and counts; the others go on. A failure of the delivery is a temporary reply, never a `250`, and never a permanent refusal for a fault of the server.
- **Logs:** peers, addresses and names by pseudonym only, as elsewhere; one line for each message, accepted or refused, with its id. No subject, no content.
- **Greeting, `EHLO` and `Received` name the mail host**, from the host set.

**Never:** no STARTTLS (2.11), no fan-out (2.12), no `XCLIENT` (2.13), no sender check nor DNS lookup, no report, no new dependency.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| One message | `DATA`; `BDAT` in one chunk, in many, last one empty | `250 2.0.0` with its id, after the commit | N/A |
| Commands out of order, twice, unknown | any state | `503`, `500` or `502`; the state is what it was | N/A |
| `RSET`, second `EHLO` | in a transaction | nothing left of it | N/A |
| `DATA` after `BDAT`; `BDAT` before `RCPT` | - | `503`; the chunk is read | N/A |
| Every recipient refused, then `DATA` pipelined | - | `554` or `503`, no `354`, what follows is commands | N/A |
| Null sender; quoted local part; address literal; IDN; plus-address; Alias | - | as `directory` resolves them | N/A |
| Peer leaves in the middle of data | any | nothing stored, spool file gone | N/A |
| Commit slower than the peer waits | the peer closes before the reply | the message is stored once; a retry of the peer is another copy | N/A |
| Delivery says temporary, refused, panics | end of data | `451`; `550 5.2.1`; `421` and closed | counted |
| Account closed between `RCPT` and the end of data | - | `550 5.2.1`, nothing stored | N/A |
| Spool: budget full, disk full, file altered | - | file; `452`; `451` | N/A |
| Kill during data, during the commit | - | no `250` was sent, or the message is there | start sweeps the spool |
| Directory changes during a session | domain removed | the next `RCPT` sees it | N/A |

</frozen-after-approval>

## Code Map

- `third_party/smtp-proto-tab/README.md` -- "What the caller must know" is the contract of the parser.
- `crates/directory/src/snapshot.rs` -- `Snapshot::resolve`, `Resolution`, `Recipients`, `hosts()` (story 2.6).
- `crates/http/src/{connection,stall,web}.rs`, `crates/tabellarius/src/lib.rs` -- how listeners, caps, deadlines and the drain are made for the web; share what is the same, where `layers.toml` allows.
- `crates/crypto` -- sealing in chunks; the key of the spool is one of the process. `crates/vfs` -- files and syncs. `crates/store/src/{lifecycle,tree}.rs` -- the file kind `spool/**` and its `StartupSweep`.
- `crates/types/src/limits.rs` -- the memory budget and what is reserved for messages in flight.
- `crates/config`, `crates/tabellarius/src/settings.rs` -- a setting and its bounds. `crates/tabellarius/src/bootstrap.rs` -- the protocol `smtp` of a listener, refused today.
- `crates/delivery` (story 2.9, part 2; branch `feat/story-2-9b-delivery`) -- `deliver`.
- Spine: AD-2, AD-8, AD-15, AD-28, AD-30. NFR-2, NFR-9, NFR-11, NFR-12, NFR-14, NFR-20.

## Tasks & Acceptance

**First half, before `delivery` is in this tree:**
- [x] `crates/smtp` -- session, replies, `Received`, limits, over a stream given by the caller. What follows the end of data is a trait of `smtp` with one method (a message with its envelope in, stored or refused or temporary out), which the tests implement.
- [x] Spool -- in the crate the layers give it to, with its sweep.
- [x] Setting, budget, limits.
- [x] Tests -- one per matrix row, on the state machine; any cut of the stream into reads gives the same replies; a fuzz target for the session; the spool under a full disk.

**Second half, once it is there:** the orchestrator says when.
- [ ] `crates/tabellarius` -- the listener, `deliver` behind the trait, the metrics.
- [ ] The limits of a delivery, as `tabellarius_smtp::Deliver` states them: a time limit in `types::limits`, checked at compile time to be under the ten minutes a sender waits (RFC 5321, section 4.5.3.2.6), past which the answer is `Temporary` and nothing is stored afterwards; how many deliveries run at once, which the assertion on the budget counts; a text that cannot be read to its end is `Temporary`.
- [ ] Forced-kill loop with a peer sending on port 25: every message that got `250` is there, once, after the start.
- [ ] The burst: 50 messages a second for one minute, anonymous memory under 1 GB, in a nightly tier. The power-loss tier covers a message received.
- [ ] End to end: the peer MTA of the harness sends a message that is stored.
- [ ] `CHANGELOG.md`, `README.md` where it says that port 25 is not served, `docs/testing.md`, `docs/security/threat-model.md`, `docs/operations/`, spine.

**Acceptance Criteria:** those of story 2.10 in `docs/prd/epics.md`.

## Implementation Notes

### First half

**Where things are.** The session, its replies and its timers are in `crates/smtp`, over any stream and without a socket. What it asks of its server is the trait `Site` (names, recipients, largest message, pseudonyms, counters), and what takes a message received whole is the trait `Deliver`, of one method. The spool is in `store`, which owns the files of the data directory and the thread pool; its key and its chunks are in `crypto`.

**Recipients.**
- `tabellarius_smtp::resolve` answers from a `directory` snapshot, and gives `postmaster` without a domain the domain of the mail host. That is the Hosted domain the name of the server is in, the longest if several are, so that `mail.example.org` belongs to `example.org`.
- The reply is chosen by a `match` that names every `Resolution` and every `AccountState`: one more does not compile until it is thought about.
- The accounts that are closed are left out before the others are counted, whatever `directory` did: an Alias of one open and one closed account delivers to the first.
- A recipient refused for good counts, whatever the reason, and one more than `SMTP_RECIPIENTS_REFUSED_MAX` closes the session (since its last message, for a Trusted relay: story 2.13). A temporary refusal does not count, but every `RCPT` counts in the limit of a transaction.

**The envelope** is a plain value, each part bounded by the command line and the number of recipients. It has what a record of the queue needs (story 2.12): the peer and its name, `SMTPUTF8`, the `DSN` parameters, the id. The queue converts it: `smtp` does not know the crate.

**Verdict on a message.** It does not depend on how the stream is cut, so it is given at the end of the message, of a chunk, or of the bytes read at most; a bare CR or LF alone is answered at once, and closes the connection (story 2.11). What the sender can never mend comes before a fault of the server, or a full disk would have it send a message that is too large again.
- A line of a message may be longer than the 1000 bytes of RFC 5321 (`SMTP_TEXT_LINE_MAX_BYTES`): ordinary mail goes past them, and the server holds no line.
- Past the largest size, `SMTP_EXCESS_BYTES_MAX` more are read to reach the end; then the session is closed. The chunks nobody asked for have an allowance of their own, filled again by a message stored.
- A peer that sends its chunks without waiting has sent the next ones when it hears that one was refused. They are thrown away with the same reply, so that a full disk does not turn into a permanent refusal at the second one, and they are no idle commands. `RSET`, `MAIL`, `EHLO` and `HELO` end that.
- A message whose recipients were all turned away is refused for now as soon as one of them was only deferred.
- When data stops coming and the message is refused already, the last reply is that refusal, not the timeout: the peer may have sent an end that is none.

**Time.** Three limits, looked at before the bytes that are there already: a command line, two reads of a message, and `SMTP_SESSION_TIMEOUT` from the start of the session or from the last message stored. The last one bounds all that is neither idle nor a message: recipients one at a time, chunks thrown away, messages refused. It leaves the largest message a sender of half a megabit a second.

**Stop.** Only a message under way holds it, between two chunks too: it goes to its end and gets its reply. Then, and at once everywhere else, the peer gets `421 4.3.2`, whatever commands it has sent ahead. A peer that does not read has `SMTP_LINGER`.

**A session that ends anywhere.** A message is counted and logged as soon as the delivery has answered, before the removal of its file and the reply. A session that is dropped logs its message as given up. One function writes that line.

**Parameters.** `ORCPT` with an address that is not ASCII is taken without `SMTPUTF8`: RFC 6533 has an ASCII form for it, which the parser has decoded by then. `MT-PRIORITY=0` is not told from its absence; it asks for nothing. Every other parameter that is not offered is `555`.

**Spool.** Memory is counted in pieces that never move, so that no more is held than is counted. Each file has a key derived from the key of the process and from its random id, and the number of a chunk is its nonce; the last chunk says so, so a file cut at a chunk does not open. There is no sync: a file means nothing to the next process. The file is gone before the peer has its reply. All the files together have `SPOOL_FILES_BYTES` (4 GiB) of the disk, counted as the memory is; past it the answer is that of a full disk, `452 4.3.1`. Without it, `SMTP_CONNECTIONS_MAX` messages at once could take about 13 GB with the default setting and 38 GB with the largest one. What the start cannot remove is logged, without its name, and stays: nobody has the key of it.

**Budget.** A session at its fullest took 197 KB when it was measured (2026-12-22), and 265 KB with its TLS session (story 2.11, 2026-12-23), under `SMTP_SESSION_BYTES`; `crates/smtp/tests/memory.rs` measures it at each run. A session is not in `MEMORY_BUDGET`, which is about an idle server: one assertion adds the ceiling of an idle server, every session, and the delivery of the largest message, and holds them under the 1 GB of NFR-2. The largest value of the setting comes from there.

**What is left for the second half, beside its tasks:**
- `crates/tabellarius/src/settings.rs` has two `#[expect(dead_code)]`, on the field `max_message_size` and on `Sections::smtp_inbound`, and `supervisor.rs` ignores the latter with `smtp_inbound: _`. All three go when the listener reads the setting; clippy then refuses the first two by itself, nothing reports the third.
- The caps on connections, in all and per address, are in `types::limits` and nothing applies them yet: the listener does, with the `421` of a connection turned away. `serve` takes the token of the drain. What stories 2.11 and 2.13 leave to the listener is in their specs.
- Nothing calls `Site::count` outside the tests: the metrics are to be made from `Event`.
- The assertion on the budget has one delivery. Once `delivery` is in the tree, it has to count as many as run at once.
- `Spool::memory_in_use` and `Spool::disk_in_use` are there for the metrics. The disk a host needs has to count `SPOOL_FILES_BYTES`: the documents for the operator are written in the second half.
- A delivery has no time limit yet: `Deliver` says what it owes, and its implementation keeps it (a task of the second half).

## Spec Change Log

- 2026-12-22, first half. The spec has the name of the server, the recipients and the setting reach the session without saying how; they are a second trait, `Site`, beside the one of the delivery. The trait of the delivery has one method, as written.
- 2026-12-22, first half. `docs/testing.md` is a task of the second half; its line on the fuzz target `smtp_session` is there already, because the nightly run takes every target from the day it exists.
- 2026-12-23, first half, after its review. An empty chunk is an idle command after a refused chunk too: it takes nothing from the allowance of the bytes thrown away, so nothing but the time would bound a peer that sends them without end, and a sender has one of them for each message.

## Review Triage Log

First half, 2026-12-22:

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | A peer whose bytes are always ready escapes the deadlines: the read is polled first | patch | The stop and the deadlines come first |
| 2 | A session has no longest life: a command every five minutes keeps it for days, and small chunks nobody asked for are not counted (three reviewers) | patch | One deadline, from the start of the session or the last message stored, in place of the one of the message; every `BDAT` that finds no message to belong to counts as an idle command |
| 3 | A stop interrupts a `BDAT` message between two chunks, new messages start while the server stops, and it waits for a chunk that is thrown away (three reviewers) | patch | A message under way ends, nothing else starts |
| 4 | A stopping server waits five minutes for a peer that does not read | patch | The time of a farewell |
| 5 | A second panic, in the counters or the log line, leaves `serve` | patch | Caught |
| 6 | `RCPT` between two chunks is never counted | patch | Idle |
| 7 | The first chunk fails to start, the next one succeeds: a message without its start is acknowledged | patch | The transaction ends with the refusal |
| 8 | The chunks after a refused one get a permanent `503`, and close the session as idle commands | patch | They get the refusal of the message again, until `RSET`, `MAIL`, `EHLO` or `HELO` |
| 9 | `DATA` after recipients that were only deferred gets a permanent refusal; after recipients the parser refused, "out of order" | patch | `451` when one was deferred, `554` when all were refused |
| 10 | `QUIT` past the limit of idle commands gets `421` | patch | Never idle |
| 11 | The files of the spool have no limit together | patch | A share, `452 4.3.1` beyond it |
| 12 | A file that vanishes during the sweep, or an entry that cannot be removed, keeps the server from starting (two reviewers) | patch | The first is what was wanted, the second is logged and skipped: nobody can read it |
| 13 | A job of the pool dropped under its lock can submit another one and wait for itself | patch | Dropped after the lock |
| 14 | No random key: the databases are closed on a thread of the runtime | patch | The key is made before they are opened |
| 15 | A session dropped after the message is stored leaves no count and no line; one dropped before leaves no line | patch | Counted and logged at once; the drop of a session logs its message |
| 16 | `Debug` of the envelope prints the addresses | patch | Written by hand |
| 17 | The contract of `Deliver` lacks its limits of time and memory, and what a file that changed must give | patch | Documented on the trait; a task of the second half |
| 18 | Tests: life of the deadline, file gone before the reply, spool failures other than a full disk at the first write, pseudonym of the account, two events, a dropped future | patch | Tests |
| 19 | The documentation of the logs says more than the code does | patch | Made exact |
| 20 | Guessing addresses costs a connection and no time | hand-over | Story 2.11, which limits what one address does: criterion added |
| 21 | The reply to a message far too large may be lost when the peer goes on sending | dismiss | Only a peer that ignores the `SIZE` offered; the server does not read without end for it, and the sender keeps its message |

## Design Notes

- **Several accounts before story 2.12.** The two choices are to refuse for now or to store one copy after the other. The second one can acknowledge a message that a crash gave to one account out of two, or make the sender deliver it twice. RFC 5321, section 4.5.3.1.10 has a client send again for the recipients that got `452`.
- **`postmaster` without a domain** goes to one domain, not to each: it is the person who runs this server who is asked for.
- **Working rules.** The orchestrator owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash and `TABELLARIUS_TARGET_VOLUME` set to the volume named in the brief, and do not edit a script while it runs. Files stay LF, without U+2014 or emoji, and no file has a name Windows refuses. Nothing is deferred: finish it or report it. Break each guard once to see a test fail.
- **Shared machine:** other lanes and other projects run beside this one. Use the volume of the brief alone, stop your own processes by PID, and do not let a test depend on how fast the machine is.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `sh scripts/check.sh audit` -- expected: exit 0
- `TABELLARIUS_KILLS=40 sh scripts/check.sh kills` -- expected: exit 0
- `sh scripts/check.sh startup` -- expected: exit 0
- `sh tests/e2e/run.sh smoke` -- expected: exit 0
