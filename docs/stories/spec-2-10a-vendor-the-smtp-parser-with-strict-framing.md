---
title: 'Story 2.10, part 1: Vendor the SMTP parser with strict framing'
type: 'feature'
created: '2026-12-22'
status: 'done'
baseline_commit: 'f60883c'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Port 25 (stories 2.10 and 2.11) needs a parser of SMTP commands and of message data. The architecture forks `smtp-proto` 0.2.5, its last permissive release (AD-24). As released, it takes a bare LF as the end of a command and lets bare CR and LF through in message data, which is what SMTP smuggling is made of.

**Approach:** Vendor the crate as `third_party/smtp-proto-tab`, audit it, and make its framing strict. No listener, no session and no crate `smtp` here: the rest of 2.10 and 2.11 builds on this.

## Boundaries & Constraints

**Always:**
- **Provenance:** the source comes from the crates.io archive of 0.2.5, whose checksum is verified and recorded. Both license files are kept, the copyright lines too; each file changed says so (Apache-2.0, section 4). The `THIRD_PARTY.md` row turns to `vendored`.
- **Gates:** the fork passes the same gates as the crates of the workspace: format, clippy, rustdoc, tests, `#![forbid(unsafe_code)]`, no panic a peer can reach. An exemption is narrow, in the source, and gives its reason.
- **Command lines:** only CRLF ends one. A bare LF, a bare CR or a NUL in a line makes it an error of its own kind, distinct from a syntax error, and never a command. After an error the receiver is at the start of the next line, whatever the way the bytes were cut into reads.
- **Message data:** only CRLF `.` CRLF ends it, the CRLF that ended the `DATA` command counting as the first one, so a lone `.` line right after `DATA` ends an empty message. A leading dot is removed as RFC 5321 (section 4.5.2) says. A bare CR or LF anywhere is remembered and reported at the end; the receiver goes on to the strict end, giving out nothing more, so that nothing in the data is ever read as a command.
- **BDAT:** chunk sizes are honored exactly. The same check of bare CR and LF applies to the data of a chunk and across two chunks, since a message is stored as it came and sent on later.
- **Lengths:** the longest command line and the longest text line are parameters, given by the caller from `types::limits`; one byte over is refused and reported, and what is over is not kept in memory.
- **Same result however it is cut:** a stream gives the same commands, data and errors for any division into reads.
- **Memory:** a receiver holds at most one line of bounded length besides what the caller takes.

**Never:** no new dependency (`memchr` is the one the fork has), no optional feature `serde` or `rkyv`, no async, no I/O, no reply text chosen here, no copy of anything published after 0.2.5: the later versions are under the AGPL and must not be read.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Command | `EHLO`, `MAIL`, `RCPT`, `DATA`, `BDAT`, `RSET`, `NOOP`, `QUIT`, `STARTTLS`, `VRFY`, `HELP`, any case | parsed with their parameters | N/A |
| Wrong line end | `NOOP\n`, `NOOP\rQUIT\r\n`, `NO\0OP\r\n` | none is a command | error of framing; next line read normally |
| Pipelining | many commands in one read, one command in many | the same commands | N/A |
| Long line | the limit, and one byte more | parsed; refused once, then the next line is read | error |
| Empty message | `DATA`, then `.\r\n` | empty message | N/A |
| End of data | `\n.\n`, `\r.\r`, `\n.\r\n`, `\r\n.\n`, `\r\n.\r`, `\r\n\0.\r\n`, `\r\r\n.\r\n` | none of them ends the message by itself | reported as bare CR or LF where there is one |
| Smuggled commands | each published vector with `MAIL FROM` after it | they stay data; the message is reported | reported |
| BDAT | sizes 0, 1, the largest number, more digits than a number holds; `LAST`; a CR at the end of a chunk and its LF in the next | exact; no error for a CRLF cut in two | error for an impossible size |
| Addresses | empty reverse path, quoted local part, address literal, source route, `SMTPUTF8`, invalid UTF-8, control characters, 1,000 characters | accepted as RFC 5321 and RFC 6531 say, or refused; never altered without a sign | error |
| Parameters | `SIZE`, `BODY`, `SMTPUTF8`, `RET`, `ENVID`, `NOTIFY`, `ORCPT`; twice the same; unknown; too large a number | parsed; a repeated or unknown one is told | error |

</frozen-after-approval>

## Code Map

- crates.io archive `smtp-proto-0.2.5.crate` -- 6,100 lines: `src/request/{parser,receiver,scan}.rs`, `src/response/{parser,generate}.rs`, `src/lib.rs`, `src/tokens.rs`. No `unsafe`.
- `docs/prd/epics.md`, stories 2.10 and 2.11 -- what the server will ask of it.
- `docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md` -- AD-24 (forks), AD-15 (hostile input), the Stack row, the commit scopes.
- `THIRD_PARTY.md`, `layers.toml` (`[forks.smtp-proto-tab]`), `deny.toml`, `Cargo.toml` (members, lints, profiles).
- `crates/tabellarius/tests/{supply_chain,workspace_policy}.rs` -- the policy tests; this is the first fork, so they meet a real one for the first time.
- `scripts/check.sh`, `.github/workflows/`, `_typos.toml`, `.gitattributes`, `fuzz/` -- what a new member and a new fuzz target touch.
- `crates/dns/src/answer.rs` -- the style of a pure module and of its tests.

## Tasks & Acceptance

**Execution:**
- [x] `third_party/smtp-proto-tab` -- the source, licenses and provenance; the optional features and their derives removed. In the Implementation Notes: the checksum, and the list of what was changed and why.
- [x] Strict framing -- one receiver for command lines, one for `DATA`, one for `BDAT`, as above. Receivers that only discard are kept only if the server needs them.
- [x] Audit of `src/request` and `src/response` -- reachable panics, integer overflow, unbounded growth, lossy conversions that change an address, cost beyond the length of the input. Each finding is fixed with a test, and listed in the Implementation Notes.
- [x] Tests -- the upstream tests kept (those that expect a bare LF to end a line are changed, not deleted), one per matrix row, and the property that the division into reads changes nothing.
- [x] `fuzz` -- targets for the commands, the message data and the replies; besides not panicking, the first two compare one read with a cut stream, and a simple strict reader written for the test with the receiver.
- [x] `layers.toml`, `THIRD_PARTY.md`, the policy tests if a real fork shows a gap in them, `docs/testing.md`, the spine if something it says is no longer true.

**Acceptance Criteria:**
- Given any stream of bytes, when it is read in any division, then no byte of message data is given as a command, and a line that does not end by CRLF is never one.
- Given `sh scripts/check.sh` and `sh scripts/check.sh audit`, when they run, then they exit 0.

## Implementation Notes

**Origin.** `https://static.crates.io/crates/smtp-proto/smtp-proto-0.2.5.crate`, SHA-256 `142a5a642c6bd7ffd7e1b525ad6a6e9921ccef992dba4663974f8519209a00c1`, equal to the checksum of the crates.io index; upstream commit `f9c4edfbda406615ed70bfb073f7eb1e5a157197`. Both are in the header of the fork's `README.md`. Nothing published after 0.2.5 was read.

**What was changed, by file** (each one says so at its top; `src/tokens.rs` is as released):

- `Cargo.toml`: written for the workspace; `memchr` is the one dependency, `serde` and `rkyv` are gone.
- `src/lib.rs`: `forbid(unsafe_code)`; the optional derives removed; errors of their own for framing, a line too long, a character, a chunk size and a repeated parameter.
- `src/request/receiver.rs`: rewritten. `RequestReceiver`, `DataReceiver` and `BdatReceiver` each take the longest line. The receivers that discard are gone: the caller drops what a refused message gave out, and nothing more is given after the fault. `refusal()` tells that a message is refused before its end.
- `src/request/parser.rs`: parses one whole line, so it cannot read into the next one; the fixes below.
- `src/request/address.rs`: new, the path of `MAIL FROM` and `RCPT TO`, and `is_domain_or_literal` for the name of `EHLO`.
- `src/request/{mod,scan}.rs`: tokens and searches that follow from the above; DEL is no longer `atext`. The names of the mechanisms are no longer tokens: they are read by the names they are written with.
- `src/response/parser.rs`: a reply is read line by line; the `EHLO` reply is read from a whole reply, by the keywords it is written with.
- `src/response/{mod,generate}.rs`: the greeting phrase, the `rkyv` form and the keyword tokens removed; a reply is written from whole lines; the fixes below.

**Findings of the audit**, each fixed with a test. No `unsafe` and no panic a peer could reach was found.

Framing:
1. A bare LF ended a command, a CR was skipped anywhere (`NO\rOP`), a NUL was let through; message data let bare CR and LF through.
2. The parser could read past its line: `MAIL FROM` and a cut `ENHANCEDSTATUSCODES` took bytes of the next line, and an `AUTH` error left the rest of its line to be read as a command.
3. Where a long command line was refused depended on the way it was cut into reads.
4. `BDAT` took text after its size, and its errors looked like any syntax error, though the chunk that may follow makes going on unsafe.

Numbers:
5. A number with too many digits started again from zero after it had saturated: a `BDAT` or `SIZE` of 21 digits gave a small number.
6. Several signs, impossible dates, and an `RRVS` action without a date were taken.

Addresses and parameters:
7. The quotes of a local part were taken off (`"a@b"@c` gave `a@b@c`), quotes were taken in a domain, spaces were dropped, control characters and DEL were taken, address literals were refused.
8. An address that is not UTF-8 was changed to hold U+FFFD.
9. `<postmaster>` gave the empty address, and an empty recipient was taken.
10. xtext: a broken `+` was dropped, bytes were read as Latin-1, and a CR, an LF or a NUL could come out. `ORCPT` of type `utf-8` (RFC 6533) was refused.
11. A repeated parameter was merged with the first or replaced it; `NOTIFY=NEVER` was taken with other values.
12. `DATA`, `QUIT`, `RSET` and `STARTTLS` took arguments in silence.
13. `KERBEROS_V4`, `KERBEROS_V5`, `NMAS_AUTHEN` and `NMAS_LOGIN` were never recognized.

Replies:
14. The memory of a reply had no bound when its lines were empty; the codes of its lines were not compared; an enhanced code over 255 was changed to 255; the state of an error stayed for the next reply.
15. The `EHLO` reply was read again from its start at each read, a cost that grows as the square of its length.
16. An `EHLO` reply without extensions had no last line, an unnamed capability left its line open, and a message of several lines was written as a reply that is not one.

**Findings of the review**, each fixed with a test (the triage log has their origin).

17. A `BDAT` line refused for its length or its characters was an error after which the session went on, into the chunk. Every refused line that starts with `BDAT` is `InvalidChunk` now, but for its framing. The rule for the session: close after `InvalidFraming` and `InvalidChunk`, go on after any other error. The strict reader follows it.
18. One byte of any kind was taken between `FROM` or `TO` and the colon.
19. U+2028, U+2029 and the bidirectional controls were taken in a command; in a domain, the full stops U+3002, U+FF0E and U+FF61, labels of any length and a hyphen at either end of a label.
20. The names of the mechanisms of more than 16 characters were read in upper case only.
21. A date could have fields of any width or empty, and text after its `Z`.
22. Quotes left open or touching something else were read as a string; the words after the argument of `AUTH`, `ATRN`, `ETRN`, `VRFY` and `EXPN` were dropped, and so were those of the name in `EHLO`.
23. `ORCPT` lost its type, and refused those it did not know; its address was held to 256 bytes, though RFC 3461, section 5.4, has a server take a parameter of 500. xtext gave text that is not ASCII.
24. `MT-PRIORITY`, `BY` and `HOLDFOR` with `HOLDUNTIL` took values their RFC refuses.
25. A reply without an enhanced code was written with `0.0.0`; one with a code no reply has was written as it was; the host name and the keywords of `NO-SOLICITING` could add a line.
26. In a reply that is read, control characters stayed in the text, an enhanced code of another class than the reply or over 255 was handled wrongly, and `SIZEX` or `SIZE=1` was read as `SIZE`.

**Where the RFC differs from the request of the review:**

- 63 bytes for every label: that is the length of a label in ASCII. The one of a label in UTF-8 is that of its `xn--` form, and its UTF-8 may be longer (RFC 5890, section 4.2). So 63 bytes hold for an ASCII label, and 59 characters for another, since after `xn--` its form has at least one for each.
- 200 to 599 for a reply that is written: RFC 5321, section 4.2, has 0 to 5 for the second digit, so 260 or 599 is refused too.
- No word after the argument of `VRFY` and `EXPN`: RFC 6531, section 3.1, gives both the parameter `SMTPUTF8`. It is taken, and told by a field of the request; any other word is refused.

**Choices the specification leaves open:**

- `\r\r\n.\r\n` does not end a message, as the matrix says, though it holds the five bytes CRLF `.` CRLF: a CRLF after a CR is not taken for a line end there. A client whose last line ends so waits for its reply; `refusal()` lets the session answer and close.
- A NUL in message data is kept and not reported: the rule for data names bare CR and LF only.
- An address is given with the quotes the peer wrote, so whoever compares two addresses has to know that `"user"@example.com` is `user@example.com`.
- Whether an address with UTF-8 may come without `SMTPUTF8` is for the session to say: `RCPT TO` does not carry the parameter.
- Spaces are tolerated around the colon of `FROM:`, before a command and after the `=` of some parameters, and words after the argument of `NOOP` and `HELP` are ignored, as upstream does. An open quote is refused there too.
- A fraction of a second in `RRVS` and an offset in `HOLDUNTIL` are taken, as upstream does, though RFC 7293 refuses the first and RFC 4865 wants a date in UTC: the meaning is not in doubt.
- `ENVID` is held to 100 bytes and `ORCPT` to 500 once decoded, which takes all that RFC 3461 has a server take and some more.
- The rows of upstream's tests that expected `BY=-10;RT`, `HOLDUNTIL` with `HOLDFOR`, or an enhanced code of class 6 in a reply 432 now expect what the RFC says. Upstream's tests of the writer, which compared it with `0.0.0` and with a copy of its own algorithm for dates, are replaced by known replies and known dates.
- The constants of the longest lines are not in `types::limits` yet: nothing would use them before the crate `smtp`, which gives them to the receivers.

**Gaps a real fork showed in the policy tests:** an empty directory named `LICENSES` passed for a license file; the provenance header `THIRD_PARTY.md` promises was never checked; nothing checked that a parser keeps its overflow checks in release (AD-15). Each is now a test. The coverage tier counted only `crates/`.

**Verification.** `sh scripts/check.sh`, `sh scripts/check.sh audit` and 300 s of each of `smtp_commands`, `smtp_data` and `smtp_replies` exit 0. 114 faults put one at a time in a copy of the fork, at least one for each guard, each fail a test of the fork; seven of them were given to the fuzz targets too, which find each within 60 s, starting from their seeds.

## Spec Change Log

## Review Triage Log

Loop 1 (2026-12-22): orchestrator (O), Blind Hunter (B), Edge Case Hunter (E), Verification Gap (V). No smuggled command, panic, overflow or unbounded memory was found.

| Finding | Decision |
| --- | --- |
| O1: a message whose end is malformed keeps the session waiting, though it is refused already | patch: the receivers tell their refusal before the end |
| E22: a `BDAT` line refused for its framing, length or characters is followed by its chunk, read as commands | patch: `InvalidChunk` for such a line; the contract is to close on it and on `InvalidFraming` |
| B5, E14, E15, B9, E13, B10: rules the caller is not told | patch: `STARTTLS`, a chunk refused, an aborted message, `BINARYMIME`, the length with extensions |
| B1, E19: `0.0.0` in replies without an enhanced code | patch |
| B2, E20: control characters in the text of a reply | patch |
| B4, V10: a value written in a reply injects a line | patch |
| E16, E17: enhanced codes that contradict the reply, or over 255 | patch |
| E18: a keyword of `EHLO` that is only the start of a word | patch |
| E1: a byte between `FROM` and its colon | patch |
| E2, E9, B13: separators, bidirectional controls and other dots in addresses | patch |
| B3, E3, V6, V9: names of mechanisms in lower case | patch |
| E4, E5: dates that are not whole | patch |
| B6, E7, B11, E6: quotes left open, words after the argument | patch; the name in `EHLO` is given whole |
| E8: the name in `EHLO` is not checked | patch: said, with a function that checks it |
| B7: the type of `ORCPT` | patch: kept as it was sent |
| B8: xtext beyond ASCII | patch |
| E10, E11, E12, B13: ranges of `BY`, `MT-PRIORITY`, `HOLDFOR` and `HOLDUNTIL` | patch, each checked in its RFC |
| V1 to V8, B14, V "state after LAST": behavior without a test, tests that prove less than they say | patch |
| B12, E21: the answers to an `AUTH` challenge cannot be read | acceptance criterion of the story of epic 8 that offers `AUTH` |
| V: the policy test cannot tell a wrong digest from the right one | reject: nothing in the repository holds the archive to compare with |

## Design Notes

- **Why go on to the strict end:** an answer sent in the middle of the data can be lost when the connection closes on bytes nobody read, and stopping early would leave the rest of the data where a command is expected. The server (story 2.11) replies once, at the end, and chooses whether to close.
- **What stays:** the parser knows commands Tabellarius does not serve (`LHLO`, `ATRN`, `BURL`). They cost nothing in the binary; removing them only makes the audit of the difference harder. Remove code only where it is wrong or needs a dependency.

**Working rules for the implementer:**
- English, author "Romain G.". No em dash (U+2014), no emoji. Text files stay LF. Placeholder names only (RFC 2606, RFC 5737).
- Comments say why, not what. No debug print, no commented-out code, no TODO. `derived-not-transcribed`: a list that repeats a constant is derived from it, and a claim about behavior has a test.
- No git write of any kind (no add, commit, checkout, stash, restore), no `rm`. Other lanes work on this machine: touch only this work tree, and keep scratch files in a private subfolder of the scratchpad.
- Nothing is deferred: a defect found in reach of this work is fixed here.
- Docker only: `export MSYS_NO_PATHCONV=1`, `TABELLARIUS_TARGET_VOLUME=tabellarius-target-2-10`, `-e CARGO_INCREMENTAL=0` for your own `docker run` commands. Never touch a resource named `lorica-*`. When you break a guard on purpose and it could loop or fill memory, cap the container (`--memory=4g`) and use `timeout`.
- Break each new guard once to see a test fail, then restore it.
- A slow command is made to finish sooner by running independent parts at the same time, never by running fewer checks. Three other lanes share 24 threads.

## Verification

- `sh scripts/check.sh` -- exit 0
- `sh scripts/check.sh audit` -- exit 0
- 300 s of each new fuzz target -- exit 0
