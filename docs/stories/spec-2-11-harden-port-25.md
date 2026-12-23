---
title: 'Story 2.11: Harden port 25: STARTTLS, strict framing and connection limits'
type: 'feature'
created: '2026-12-22'
status: 'done'
baseline_commit: 'a6f39ea'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Port 25 takes mail in plaintext only, and nothing limits what one address does across its connections.

**Approach:** Offer `STARTTLS` with the certificate of the mail host, forget everything said before the handshake, close on what is framed badly, and complete the limits.

## Boundaries & Constraints

**Always:**
- **Certificate:** on SMTP, a peer that names no host, or a host without a certificate valid now, gets that of the mail host. HTTPS keeps refusing both. When that one is not valid now, it serves all the same, on SMTP alone: an expired certificate keeps the encryption of the senders that do not check it. `STARTTLS` is offered as soon as the mail host has a certificate, asked at each `EHLO`; without one the server takes mail in plaintext. After `STARTTLS` was accepted, a handshake that fails ends the connection: it never goes back to plaintext.
- **Policy:** the SMTP configuration of `tls`: floor TLS 1.2, X25519MLKEM768 first, a classical group always there. TLS 1.0 and 1.1 are never negotiated; a peer that has nothing else comes back in plaintext and is served (AD-10).
- **Before the handshake:** any byte received after the `STARTTLS` line and before the handshake closes the connection, with no reply after the refusal and without a handshake. After it, the session is new: greeting name, transaction, counters of the message, all gone, but what limits the peer (deadline of the session, commands, refused recipients) goes on. `STARTTLS` is not offered again, and refused if sent; it is refused inside a transaction, and with an argument.
- **Trace:** the transport is `ESMTPS` (RFC 3848), `UTF8SMTPS` (RFC 6531), with the version and the cipher of the session, the latter in the `tls` clause of RFC 8314, section 4.3. A message in plaintext says so by its transport, as now.
- **Framing:** a bare CR or LF in a command or in a message gets its permanent reply, then the connection closes; so does a refused `BDAT` line. The server does not wait for the end of a message it refuses for that.
- **Limits:** 256 connections in all, 20 for an address, an IPv6 network counted as `listeners.rs` counts it for the web; past a cap `421 4.7.0` and closed, without a session. Recipients refused as unknown are counted for an address across its sessions, in a table of bounded size, and past a limit the refusal of each further one comes after a wait of `types::limits`. Its known recipients are served as before, and nobody is turned away for what an address did: many senders share one. Each limit hit is counted by kind, never by account or address.
- **Stop:** new commands get `421`, a message under way reaches its commit within the drain deadline, a handshake under way is dropped.

**Never:** no client certificate, no DANE or MTA-STS (epic 8), no sender check, no greylisting, no new dependency.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| `STARTTLS` | certificate valid | `220 2.0.0`, handshake, new session, `EHLO` without `STARTTLS` | N/A |
| Name in the handshake | none; unknown; mail host; a client host name with its certificate | mail host; mail host; it; its own | N/A |
| No certificate | `EHLO`, `STARTTLS` | not offered; `454 4.7.0`; mail in plaintext | N/A |
| Certificate of the mail host expired, not begun | `EHLO`, `STARTTLS` | offered, served | the alert on its expiry is that of story 2.8 |
| Certificate renewed or gone between `EHLO` and the handshake | - | the one in use at the handshake; the handshake fails and the connection closes | counted |
| Bytes after `STARTTLS` | in the same segment, in the next one before the handshake | closed, none of them ever a command | counted |
| TLS 1.1 at most; no common group; plain text instead of a handshake; silence | - | handshake refused and closed; the peer may come back in plaintext | counted, timed out |
| `STARTTLS` twice, in a transaction, with an argument, before `EHLO`, after `HELO` | - | `503`, `503`, `501`, `503`, as the RFCs say | N/A |
| Smuggling vectors | each, `DATA` and `BDAT`, plain and TLS | permanent reply, closed, nothing stored | N/A |
| 21st connection of an address; 257th in all | - | `421`, closed | counted |
| Address that guesses recipients | past the limit, across sessions: unknown recipient; known one | `550` after the wait; served at once | counted |
| Stop | in a command, a message, a handshake | as above | N/A |

</frozen-after-approval>

## Code Map

- `crates/tls/src/server.rs` -- `Serves::Smtp`, `ByName`, `configurations`. `certificates.rs` -- `Certificates::get`.
- `crates/smtp` (story 2.10, not in this tree yet) -- `connection.rs`, `session.rs`, `trace.rs`, `extension.rs`.
- `crates/tabellarius/src/listeners.rs` -- the caps of the web listeners, to share rather than copy.
- `third_party/smtp-proto-tab` -- framing, `InvalidFraming`.
- Spine: AD-10, AD-15, AD-16, AD-30. NFR-9, NFR-18, NFR-20.

## Tasks & Acceptance

**First half, in `tls` alone:**
- [x] `crates/tls` -- the certificate of the mail host for SMTP, given by the caller at each handshake; whether a name has a certificate valid now; the version and the cipher of a session by their IANA names.
- [x] Tests -- one per row of the matrix about names, dates and versions, with a real client of each kind (rustls; `openssl s_client` of the CI image if it has one, for TLS 1.1).

**Second half, once the session of story 2.10 is there:** the orchestrator says when.
- [x] `crates/smtp` -- `STARTTLS`, the trace, the framing, the recipients guessed over several sessions, an `Event` for each limit; their tests, the fuzz target, `docs/testing.md`, the threat model, the spine.
- [x] `crates/tabellarius` -- what the notes below leave to the listener.
- [x] End to end -- the peer MTA sends under TLS and in plaintext; the smuggling vectors, directly and through it, in the nightly tier.
- [x] `CHANGELOG.md`, `docs/operations/`; `docs/testing.md` and the threat model for the listener and the end-to-end cases.

**Acceptance Criteria:** those of story 2.11 in `docs/prd/epics.md`.

## Implementation Notes

**First half (`crates/tls`).**

- `Serves::Smtp { mail_host }` carries the name at each handshake, so a change of the mail host needs no new `ServerTls`. The certificate is chosen once, at the start of the handshake, and given to rustls as it is: what was asked and what is shown cannot differ.
- The choice on SMTP: the certificate of the name asked that is valid now, or that of the mail host, or the last one of the mail host whatever its dates. Without any, the handshake fails with `HandshakeError::NoCertificate`, and the peer gets an alert. HTTPS keeps its refusals. The reason is at `Serves::Smtp` and in the threat model.
- `ServerTls::has_certificate_whatever_its_dates` is the question of each `EHLO`. It is about the moment it is asked: the handshake asks again.
- `crates/acme` never leaves a certificate out of the snapshot for its dates: `put_in_use` gives all it stores for the names of the host set, and a date alone deletes none. An expired one that was loaded at a start is served on SMTP, which a test of that crate shows.
- `Negotiated::of` gives the version as `TLSv1.2` or `TLSv1.3`, what other mail servers write: the IANA has no registry of version names. rustls names the suites of TLS 1.3 `TLS13_...`; the name of the registry is `TLS_...`. Every suite is compared with the table of `openssl ciphers -stdname`.
- A name in the handshake no host can have, such as one with a space, is refused by rustls with an alert before the server chooses anything, on SMTP too. An IP address there counts as no name. One final dot, which RFC 6066, section 3, forbids, is dropped by `rustls-pki-types` as it reads the name, so finding 2 of the review was not a fault and no code was added; the test with `openssl`, which sends the dot, holds it on SMTP and on HTTPS.
- `openssl s_client -tls1_1` gets a `handshake_failure` alert, not `protocol_version`: its hello lacks an extension rustls asks for first. That case shows an alert and no session, not that the version is why; `tls_1_1_is_refused_with_an_alert`, with a hello right but for its version, holds the floor.
- `acme-tls/1` offered on SMTP was refused as an unknown name; it now gets an ordinary session with the certificate of the mail host, never the answer to the challenge.

**Second half, the session (`crates/smtp`).**

- **One function serves:** `serve(stream, peer, server, goodbye)`, over a stream in plaintext that may become a TLS one. The connection after the handshake is a new value, made from the session and its deadline alone, so nothing read in plaintext can go over: the compiler holds that, not a line that clears a buffer. The reads of the plaintext buffer that are left when `STARTTLS` is taken are looked at only to refuse them.
- **Bytes before the handshake:** those the server finds when it takes `STARTTLS`, in the same read or shown by the stream, get `554 5.5.1` and the connection closes. A socket may have bytes it does not show yet; they go to the handshake, as those that come after the `220` do, and it fails on them. So which event counts them is not certain, and that none is ever a command is: a test over a real socket holds that.
- **What goes over:** the deadline of the session, the idle commands, the refused recipients, the bytes thrown away. The client an `XCLIENT` gave does not (RFC 3207, section 4.2): the relay says it again.
- **Trace:** `by <host> with ESMTPS id <id> tls <cipher> (<version>);`. RFC 8314 has no place for the version, so it is a comment. `HELO` over TLS is `SMTP`, since RFC 3848 has no name for it, and the clause still says it was encrypted.
- **Framing:** before this work the verdict on a bare CR or LF in a message came at its end, and the session went on. It now comes with the byte, in a command too, even when the line has no end yet; the fork tells it through `RequestReceiver::refusal`. A text line that is too long, which hides no command, is still refused at the end of the message, and the session goes on. A NUL before the dot, one of the published vectors, is an ordinary byte here: the message goes on, and is one.
- **Guesses:** `Guesses`, a table of `SMTP_GUESSERS_MAX` addresses that takes no new one when it is full, so nobody can be made to be forgotten; each goes with the first session after its hour. An IPv6 address is in it by its /64 alone, and what a /48 named is added up from those: it cannot count what its /64 does not. The table takes all its memory with its first address, so it never holds two of itself while it grows.
- **The wait:** the session writes the replies that are due, lets `SMTP_GUESS_WAIT` go by, and answers. It reads nothing meanwhile: what the peer sends stays in the stream and is answered afterwards, and what follows a `STARTTLS` in it is refused as any other. The refusal that closes the session, one recipient too many, waits as well.
- **A peer that leaves during the wait** keeps its place: `serve` returns once the wait is over, and the caller counts the connection until then. A known recipient is answered at once, so the silence tells a guesser as much as the refusal, and leaving would else have been a way not to pay for it. A stop and the end of the session end the wait.
- **A Trusted relay and the guesses:** what it relays is counted for the client it names, and for nobody when it names none; it never waits. Its count of refused recipients in a session starts again with each message stored, which the spec of story 2.13 names.
- **Handshakes that fail** are counted. Those that fail for the policy or for want of a certificate leave an error line too, without the peer: the server is what has to be mended.
- **Memory:** measured on 2026-12-23, a session at its fullest took 232 KB with a record of data cut before its end, and 265 KB with a handshake message that does not end, under `SMTP_SESSION_BYTES`. `rustls` holds up to 64 KiB of the latter, after the handshake too.

**The listener (`crates/tabellarius/src/inbound.rs`).**

- **Caps:** `421 4.7.0` past one, by one write, and a counter of its own: no session exists then, so no `Event` does. The networks an IPv6 address counts by are those of `types::peer`, for the web listeners too. A connection counts until `serve` returns, so a guesser that left holds its place during the wait.
- One `Guesses` and one `ServerTls` for the process. The gauge `smtp_guessers` shows the first: at `SMTP_GUESSERS_MAX`, the addresses that are not in the table are not counted.
- **Cut at the drain deadline:** `serve` has a second token, `cut`, for the moment the server waits for no peer any more. A session in the middle of a message then gives it up and says `421`, or the refusal the message has already, by one write that waits for nothing, over TLS too. When bytes are under way to a peer that does not read, that write is not possible, and the connection closes without a word: the sender keeps its message either way. A message handed to the delivery gets its answer first (story 2.10 says what the listener does for that).

**End to end (`run.sh mail`).**

- The Postfix of the harness relays in plaintext before the server has a certificate and over TLS once Pebble gave it one, which it finds by itself, and `openssl s_client` verifies that certificate and sends a message.
- Postfix takes away the stray line ends by default. The harness has it take the messages, hide the lone dots as it does for its own safety, and pass on the stray CR (`smtpd_forbid_bare_newline=normalize`, `cleanup_replace_stray_cr_lf=no`), so that both sides are seen: what it hides is stored as one message, what it passes on is refused. A vector that holds a true end of message is sent to the server alone: for Postfix it is two messages, and rightly so.

## Spec Change Log

- 2026-12-23: the criterion on the smuggling vectors in `epics.md` says what the harness can show: a peer MTA makes some of them harmless before they come here, and those with a true end are two messages for it. The specification was not changed for it.
- 2026-12-23: the listener, the end-to-end cases and the documents are done. Nothing was changed in the specification.
- 2026-12-23: after the review of the second half, an address past the limit of unknown recipients is slowed on its unknown recipients instead of refused. Large providers send for many people from few addresses, so a refusal would let any of their users stop their mail. Avoid: any limit across sessions that keeps known recipients from being served. The criterion in `epics.md` says the same.
- 2026-12-23: a peer that leaves during its wait keeps its place until the wait is over, so that the criterion in `epics.md` holds for a guesser that does not wait for the refusal. The specification was not changed for it.
- 2026-12-23: the findings of the triage of the second half are corrected; the notes above say how. The specification was not changed for it.
- 2026-12-23: the session has its part of the second half. Nothing was changed in the specification.
- 2026-12-23: first half done. Nothing was changed in the specification.
- 2026-12-23: after the review, SMTP serves the certificate of the mail host whatever its dates, and `STARTTLS` is offered as soon as there is one.

## Review Triage Log

Second half, 2026-12-23 (B: blind, E: edge cases, V: verification):

| # | Finding | Verdict | What is done |
|---|---|---|---|
| B1 | A stranger with an account at a large provider has the mail of its shared networks refused, hour after hour | bad spec | The specification asked for it. Nobody is turned away any more: past the limit, the refusal of an unknown recipient waits |
| B2 | With a full table, one network of 64 bits fills the count of its network of 48 bits | patch | Both are counted or neither |
| B3 | One actor fills the table, and an address that is not in it is not counted | keep, say it | Whoever has the networks that takes can guess from each of them; the gauge shows it |
| B4, V3 | A relay loses its session after 20 refused recipients, whoever named them, and the test named for the opposite does not try | patch | For a Trusted relay the count starts again with each stored message; pinned in one session |
| B5 | A relay taken off the list keeps its right as long as its session lasts | keep, say it | Specified so; the operator documents say that a restart ends it |
| B6 | On a socket, bytes that came before the handshake may be missed by the check | say it | They go to the handshake, which fails: never commands. The comments and the event say so |
| B7, E6 | The table passes its bound while it grows | patch | |
| B8, V | The threat model says a stranger's `XCLIENT` is answered as an unknown command | patch the text | |
| E1, V | A peer that does not read is not counted as timed out | patch | |
| E2 | A handshake that fails by the server's fault leaves no log line | patch | |
| E3, V4 | Nothing makes a listener ask `turns_away` | gone with B1 | |
| E4 | The clock of the fuzz target ends, and guesses then add up | patch | |
| E5 | A call for a relay forgets nothing | patch | |
| E7 | The fullest TLS session is not the one measured | patch | Measure it |
| V1 | No test stops the server during an encrypted session | patch | |
| V2 | The fake of the logs ignores which address it is given | patch | |
| V5, V6, V7 | Logs of a guesser and of a failed handshake; limits across `XCLIENT` and `XFORWARD`; the text of two refusals | patch | |

First half, 2026-12-23:

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | An expired certificate of the mail host turns port 25 to plaintext, and a sender under DANE stops sending | patch | SMTP serves the last certificate of the mail host whatever its dates: a sender that checks refuses it either way, one that does not keeps its encryption |
| 2 | A name with a final dot in the handshake misses its certificate | dismiss | rustls drops the dot as it reads the name; a test holds it |
| 3 | A name no host can have fails before the choice of a certificate | patch | Documented: rustls refuses it |
| 4 | The test with `openssl` waits for ever when the client does not start, and claims more than it shows of TLS 1.1 | patch | A timeout that shows the output; an exact comment |

## Design Notes

- **Working rules.** The orchestrator owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash and `TABELLARIUS_TARGET_VOLUME` set to the volume named in the brief, and do not edit a script while it runs. Files stay LF, without U+2014 or emoji, and no file has a name Windows refuses. Nothing is deferred: finish it or report it. Break each guard once, in a copy, to see a test fail.
- **Shared machine:** other lanes and other projects run beside this one. Use the volume of the brief alone, stop your own processes by PID, and do not let a test depend on how fast the machine is.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `sh scripts/check.sh audit` -- expected: exit 0
