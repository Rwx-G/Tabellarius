---
title: 'Story 2.11: Harden port 25: STARTTLS, strict framing and connection limits'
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

**Problem:** Port 25 takes mail in plaintext only, and nothing limits what one address does across its connections.

**Approach:** Offer `STARTTLS` with the certificate of the mail host, forget everything said before the handshake, close on what is framed badly, and complete the limits.

## Boundaries & Constraints

**Always:**
- **Certificate:** on SMTP, a peer that names no host, or a host without a certificate valid now, gets that of the mail host. HTTPS keeps refusing both. When that one is not valid now, it serves all the same, on SMTP alone: an expired certificate keeps the encryption of the senders that do not check it. `STARTTLS` is offered as soon as the mail host has a certificate, asked at each `EHLO`; without one the server takes mail in plaintext. After `STARTTLS` was accepted, a handshake that fails ends the connection: it never goes back to plaintext.
- **Policy:** the SMTP configuration of `tls`: floor TLS 1.2, X25519MLKEM768 first, a classical group always there. TLS 1.0 and 1.1 are never negotiated; a peer that has nothing else comes back in plaintext and is served (AD-10).
- **Before the handshake:** any byte received after the `STARTTLS` line and before the handshake closes the connection, with no reply after the refusal and without a handshake. After it, the session is new: greeting name, transaction, counters of the message, all gone, but what limits the peer (deadline of the session, commands, refused recipients) goes on. `STARTTLS` is not offered again, and refused if sent; it is refused inside a transaction, and with an argument.
- **Trace:** the transport is `ESMTPS` (RFC 3848), `UTF8SMTPS` (RFC 6531), with the version and the cipher of the session, the latter in the `tls` clause of RFC 8314, section 4.3. A message in plaintext says so by its transport, as now.
- **Framing:** a bare CR or LF in a command or in a message gets its permanent reply, then the connection closes; so does a refused `BDAT` line. The server does not wait for the end of a message it refuses for that.
- **Limits:** 256 connections in all, 20 for an address, an IPv6 network counted as `listeners.rs` counts it for the web; past a cap `421 4.7.0` and closed, without a session. Recipients refused as unknown are counted for an address across its sessions, in a table of bounded size, and past a limit its connections get `421` for a time. Each limit hit is counted by kind, never by account or address.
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
| Address that guesses recipients | across sessions | `421` at the connection for a time, then served again | counted |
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
- [ ] `crates/smtp`, `crates/tabellarius` -- the rest.
- [ ] End to end -- the peer MTA sends under TLS and in plaintext; the smuggling vectors, directly and through it, in the nightly tier.
- [ ] `CHANGELOG.md`, `docs/testing.md`, `docs/security/threat-model.md`, `docs/operations/`, spine.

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

## Spec Change Log

- 2026-12-23: first half done. Nothing was changed in the specification.
- 2026-12-23: after the review, SMTP serves the certificate of the mail host whatever its dates, and `STARTTLS` is offered as soon as there is one.

## Review Triage Log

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
