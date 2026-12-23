---
title: 'Story 2.13: Accept mail from a Trusted relay with the original client data'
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

**Problem:** During Shadow mode and the Cutover window, mail comes through the previous server, and what the server knows of the sender is that relay.

**Approach:** Believe `XCLIENT` and `XFORWARD` from the addresses the Administrator lists, carry the original client beside the relay, and refuse both commands to anybody else.

## Boundaries & Constraints

**Always:**
- **Setting:** `smtp.inbound.trusted_relays`, a list of single IPv4 and IPv6 addresses, empty by default, weakening security, bounded in number. An address mapped into IPv6 is the IPv4 one. No network, no name. A change holds for the connections opened after it.
- **Commands:** those of Postfix's `XCLIENT_README` and `XFORWARD_README`, with their encoding (xtext), `[UNAVAILABLE]` and `[TEMPUNAVAIL]`, the `IPV6:` prefix, attribute names in either case, bounded in number and length. An attribute repeated or unknown, an encoding that is broken or an address that is none refuses the command whole and changes nothing; the value of an attribute nothing uses is not judged. Both are offered in `EHLO` with the attributes taken, to a Trusted relay alone.
- **Effect:** `XCLIENT` starts the session afresh, as its document says; `XFORWARD` holds for what its document says. Neither is taken inside a transaction. The attributes that name a login or a destination are refused: they would say who is authenticated or where the peer connected, which no relay decides here.
- **Peer:** one type in `types` (AD-16) holds the address the connection comes from and, apart, the original client: its address and its `HELO` name, each present or not. Nothing can take one for the other: caps, logs and `Received` use the relay, the sender checks of epic 4 the original client.
- **Anybody else:** the command is refused as an unknown one, nothing changes, and it is counted. A Trusted relay gets no other right: its recipients are resolved as those of any peer.
- **Stored:** the delivery gets both, and the message keeps the original client data where epic 4 reads them.

**Never:** no PROXY protocol, no trust in a `Received` header, no exemption from any limit but those a story names, no new dependency.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Trusted, `XCLIENT` | `ADDR` and `HELO`; one of them; IPv6; `[UNAVAILABLE]` | taken; the other unknown; taken; unknown | N/A |
| Trusted, `XFORWARD` | the same, over several commands, as Postfix sends them | taken together | N/A |
| Malformed | bad xtext, control character, name for `ADDR`, repeated, unknown, too long, no attribute | `501`, nothing changed | N/A |
| Inside a transaction | either | `503` | N/A |
| Not trusted | either | `500` or `502`, as an unknown command; not offered | counted |
| Relay to a domain that is not hosted | trusted | `550 5.7.1` | N/A |
| Setting changed | relay removed while connected | its connection keeps its right, the next one has none | audited |

</frozen-after-approval>

## Code Map

- `third_party/smtp-proto-tab/src/request/` -- the parser and its README, which lists what the fork changes. `fuzz/` -- its targets.
- `crates/types/src/` -- no type for a peer yet. `crates/config/src/value.rs`, `crates/tabellarius/src/settings.rs` -- `tls.groups` is a list held as text, checked by a function.
- `crates/smtp` (story 2.10, not in this tree yet) -- `Envelope`, `extension.rs`, `trace.rs`.
- Spine: AD-16 (names `XCLIENT`: add `XFORWARD`), AD-23. NFR-20.

## Tasks & Acceptance

**First half, without the session:**
- [x] `third_party/smtp-proto-tab` -- the two commands, as the other ones are read: strict, bounded, fuzzed; its README.
- [x] `crates/types` -- the peer.
- [x] The setting, its check and its text; `docs/` that lists the settings, if one does.
- [x] Tests -- the commands as Postfix 3 writes them, taken from its documents and its source, each malformed row, any cut into reads.
- [x] Spine, AD-16.

**Second half, once the session of story 2.10 is there:** the orchestrator says when.
- [x] `crates/smtp` -- the two commands in the session, the peer in the envelope; their tests, the fuzz target, `docs/testing.md`, the threat model, the spine.
- [x] `crates/tabellarius` -- what the notes below leave to the listener.
- [x] End to end -- the peer MTA of the harness, a Postfix or what stands for it, relays with its original client.
- [x] `CHANGELOG.md`, `docs/operations/`; `docs/testing.md` and the threat model for the end-to-end cases.

**Acceptance Criteria:** those of story 2.13 in `docs/prd/epics.md`.

## Implementation Notes

**First half.** The documents and the source read are those of Postfix 3.12-20261212.

- **What is wrong with a command is inside its `Request`** (`client: Result<ForwardedClient, Error>`): the session has to answer a peer it does not trust as for an unknown command even when the command is malformed. A line refused for its framing, its length or its characters is refused before its command is known, as every line.
- **Taken and left out:** `NAME`, `PORT`, `PROTO`, and `IDENT` and `SOURCE` of `XFORWARD`, are offered and dropped, because the peer holds an address and a `HELO` name alone. Their values are not judged, but for the encoding and the length. Refused as unknown: `LOGIN`, `DESTADDR`, `DESTPORT`, and `REVERSE_NAME`, which is in the source of Postfix and not in its document.
- **What cannot be used:** Postfix masks a space and `<>()\";@` with `?` in what it takes. Here a `HELO` name that holds one, or a control character, or what is not ASCII, or that is too long, is `Unavailable`, and the address beside it stays. Text that is not xtext, which Postfix takes, refuses the command; a raw `=`, which its client sends, does not.
- **Length:** a value too long refuses the command, but in `HELO`. So the rows "control character" and "too long" of the matrix hold for the address, and the second for the attributes nothing uses.
- `[TEMPUNAVAIL]` is a value of `NAME` in `XCLIENT` alone, as the document says, so nothing reads it.
- `Forwarded::NotGiven` says what is not in one command. **For the second half:** an `XCLIENT` replaces all that was known, so what it does not give is not known, until the next one; `XFORWARD` commands add up until the transaction that follows them ends, however it does, then all they said is forgotten. The session keeps the two apart.
- **Peer:** `TrustedRelays::peer` alone gives a relay peer; `Peer::speak_for` does nothing on another. `Peer::sending_client` says whom to judge: `Direct`, `Relayed`, or `Unknown` for a client whose address nobody knows, even when its `HELO` name is. An original address that is loopback, unspecified, multicast or broadcast is not known. No `Debug` shows an address or a name.
- **Setting:** registered, checked and audited. Nothing reads it before the session does: its handle is not kept yet.
- No page of `docs/` lists the settings.

**Second half, the session (`crates/smtp`).**

- **The peer is given when the connection opens:** the caller of `serve` makes it with `TrustedRelays::peer` from the list in force then, and the session never asks the list. So a relay removed while it is connected keeps its right until it leaves.
- **Lifetimes:** as said above. `XFORWARD` is taken with the `MAIL` that is accepted, so a refused `MAIL` leaves it for the next one; `RSET`, `EHLO` and `HELO` forget it. For its message it stands in the place of the client of `XCLIENT` whole: a name of one is never put beside an address of the other.
- **`XCLIENT` replaces.** Postfix keeps over several `XCLIENT` commands what the last one does not give, and advises to send `HELO` first and `ADDR` last. Here a client sent that way loses its `HELO` name and keeps its address: not known is safer than the name of another client.
- **`XCLIENT`** answers `220` with the greeting, and the peer says `EHLO` again. The TLS session stays, and so does all that limits the peer. `STARTTLS` after it forgets the client.
- **Anybody else** gets `502 5.5.1` for a malformed command as for a right one, counted as `Event::RelayCommandRefused` and as an idle command.
- `Envelope::peer` is the `Peer`; `Peer::address` is the relay, `Peer::sending_client` whom to judge. `Received` names the relay and what it said in `EHLO`. No log line has an address: `Site` gives the pseudonym of the relay.
- **The one exemption of a relay from a limit:** the recipients refused for good in a session (`SMTP_RECIPIENTS_REFUSED_MAX`) are counted since the last message stored, not since the start of the session. Strangers name them, and a relay that keeps its session would lose it to them. Without a message in between, the limit is that of any peer.
- What strangers guess through a relay is counted for the client it names, and never makes the relay wait: see the spec of story 2.11.

**The listener.** `Smtp::admit` reads `smtp.inbound.trusted_relays` for each connection and gives `serve` the peer it makes. A test of the binary has a connection open on each side of two changes of the list.

**End to end.** The Postfix of the harness has `smtp_send_xforward_command` on. While its address is in the list it sends `XFORWARD` with the address and the `HELO` name of its own client, and each command is taken; once the list is empty it is not offered the command and sends none, over a new connection. This is read in its log. No protocol shows yet what the server makes of the client, so the test reads it in the account database; `crates/smtp/tests/relay.rs` holds the rest.

**For the operator**, `docs/operations/interim-host.md` says how to name a relay, that one taken off the list keeps its right until its session ends, that a busy one may put that off, and that a restart ends it.

**The last criterion** came with the second half of story 2.12, which changes the same path: the row of a message has the address and the `HELO` name of the client, whether it was delivered at once or went through a record, whose envelope has them too. Of a peer that is no relay they are its own, and no field says which of the two it is. What a relay did not name stays not known.

## Spec Change Log

- 2026-12-23: the last criterion is done, with story 2.12. Nothing was changed in the specification. The end-to-end check of the stored client is written and was not run yet.
- 2026-12-23: the listener, the end-to-end case and the documents are done. Nothing was changed in the specification. What stores a message keeps nothing of the client yet: the record of the queue is for story 2.12, a message delivered at once for epic 4.
- 2026-12-23: after the review of the second half, the notes name the one limit that is another for a relay, and what the operator has to know of one taken off the list. The specification was not changed for it.
- 2026-12-23: the session has its part of the second half. Nothing was changed in the specification.
- 2026-12-23: first half done. The design note on what Postfix sends was checked in its source and holds: its SMTP client writes `XFORWARD` alone, and only when `smtp_send_xforward_command` is on, which it is not by default.
- 2026-12-23: after the review, the value of an attribute nothing uses is not judged, and a `HELO` name that cannot be used is not known.

## Review Triage Log

First half, 2026-12-23:

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | An odd value in an attribute nothing uses, or a `HELO` a stranger made so, refuses the command and loses the address beside it | patch | Attributes that are not used are not judged; a `HELO` that cannot be used counts as unavailable; only what is malformed, and an address that is none, refuses |
| 2 | The documentation of `NotGiven` has a second client judged by the name of the first | patch | It says what is in the command, no more; the lifetimes are in the README |
| 3 | A caller can make a trusted peer without asking the list, or take the relay for the client | patch | The list alone gives a relay peer; one accessor says whom to judge, with a case for a client that is not known |
| 4 | Mail the relay made itself has a loopback client, which would fail SPF | patch | An address no client can have counts as not known |
| 5 | The list takes addresses no peer has, and a link-local one, which trusts every link (two reviewers) | patch | Refused |
| 6 | `Debug` prints the address and the name | patch | Written by hand |
| 7 | No test holds the setting to its rule and its empty default, nor the names of the two requests | patch | Tests |
| 8 | A raw `=` in a value is taken, a line of a test is not one Postfix writes, the second reader borrows a rule | patch | Documented and tested; moved; it has no rule to borrow any more |

## Design Notes

- **Which one Postfix sends:** its SMTP client sends `XFORWARD` (`smtp_send_xforward_command`) and has no setting that makes it send `XCLIENT`, which other proxies send. Modoboa runs Postfix, so `XFORWARD` is the one the Cutover needs, and `XCLIENT` the one AD-16 names. Check it in the documents of Postfix and correct this note if it is wrong.
- **Working rules.** The orchestrator owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash and `TABELLARIUS_TARGET_VOLUME` set to the volume named in the brief, and do not edit a script while it runs. Files stay LF, without U+2014 or emoji, and no file has a name Windows refuses. Nothing is deferred: finish it or report it. Break each guard once, in a copy, to see a test fail.
- **Shared machine:** other lanes and other projects run beside this one. Use the volume of the brief alone, stop your own processes by PID, and do not let a test depend on how fast the machine is.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `sh scripts/check.sh audit` -- expected: exit 0
