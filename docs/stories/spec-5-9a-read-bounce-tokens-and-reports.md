---
title: 'Story 5.9a: Write and read bounce tokens, and read delivery reports'
type: 'feature'
created: '2026-12-31'
status: 'ready-for-dev'
baseline_commit: 'c4bf4a1e'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-5-context.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** A bounce can only be attributed by an address nobody can forge and a report nobody can abuse. Nothing in the server writes the one or reads the other.

**Approach:** The parts of story 5.9 without state: the token of a return path in `types`, its MAC in `crypto`, the reader of delivery reports in `mime`, with their fuzz targets. Story 5.9 gives them keys, a port and the Delivery history.

## Boundaries & Constraints

**Always:**
- **Token.** 27 bytes, big-endian: format (1), version of the key (2), `DeliveryId` (8), the first 16 bytes of an HMAC-SHA-256 of all that precedes. The `DeliveryId` of story 5.2 names one message and one recipient.
- **Written** as `b+` and 44 characters of lowercase base32, the alphabet of the ids: 46 of the 64 bytes of a local part. Read in any case, for servers on the way change it, and without quotes ([`unquoted`]).
- **Structure.** A local part is a token when the prefix, length, alphabet, format, zero padding and an id other than zero all fit. Anything else is an ordinary address. Reading the structure says nothing of the MAC, and the types keep the two apart: only a verified token gives its `DeliveryId`.
- **MAC.** A `MacLabel` of its own, from the server DEK alone, with the version of the key as its required scope. Compared in constant time, on 16 bytes, by `crypto`.
- **Report.** `mime` reads the `message/delivery-status` (RFC 3464) and `message/global-delivery-status` (RFC 6533) that is a direct part of the outermost multipart, whatever `report-type` says. One inside a returned message is never read: a stranger wrote it.
- **What a report gives:** the reporting server, and for each recipient `Original-Recipient`, `Final-Recipient`, `Action`, `Status`, `Remote-MTA`, `Diagnostic-Code` with its type. Address types `rfc822` and `utf-8`, xtext and the UTF-8 forms decoded. Unknown fields are ignored; the first of a repeated one counts.
- **Failed or not.** `failed` alone is a failure. `delayed`, `relayed`, `expanded` and `delivered` are none. Without an `Action`, or with an unknown one, only a `Status` of class 5 is.
- **Codes.** The reader gives the basic and the enhanced code of an `smtp` diagnostic beside `Status`; story 5.10 says which wins.
- **Other formats** are rows of one table: the marks a format is known by, where its recipients and answers stand, its source. Two at first: QSBMF of qmail (`cr.yp.to/proto/qsbmf.txt`) and the text Exim writes with `X-Failed-Recipients`. They only ever say "failed": a notice of delay matches no row. A standard part, even unreadable, excludes them.
- **Limits** in `types::limits`: only the first 256 KiB of a message are read, 64 KiB of the status part, 100 recipients, 1 KiB of each answer, 255 bytes of a host. An answer is one line ([`is_one_line`]), cut at a character. Work and memory are linear in what is read. A report that passes a limit gives what was read before and says so.
- **Debug** of a token, an address and an answer shows none of their text.

**Never:**
- A key ring, a table, a session, a count: story 5.9. A classification: story 5.10.
- A guess from the subject, the language or words of a text outside the table; a feedback report (ARF).
- A second MIME parser, or a dependency.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Token | written, then uppercased or quoted | same token, MAC valid | N/A |
| Altered | one bit of any byte | not a token, or MAC refused | N/A |
| Ordinary | `b+news`, `b`, 43 or 45 characters, padding set | not a token | N/A |
| Other version | the MAC of version 1 under version 2 | refused | N/A |
| Report | two recipients, one `failed`, one `delayed` | both, each with its action | N/A |
| Encoded | status part in base64 or quoted-printable | read | N/A |
| Hidden | a report inside the returned message only | no report | N/A |
| Cut | the message ends in the status part | recipients read whole | says it is not whole |
| Folded | `Diagnostic-Code` on 5 lines, with controls | one line | cut at the limit |
| QSBMF | two failure paragraphs, then the copy | two failures, nothing of the copy | N/A |
| Exim, delayed | "has not yet been delivered" | no report | N/A |
| Out of office | `Auto-Submitted: auto-replied` | no report | N/A |

</frozen-after-approval>

## Code Map

- `crates/types/src/id.rs` base32 (`write_id256`, `parse_id256`: make the code shared by any length), `allocated_id!`; `address.rs` `unquoted`; `text.rs` `is_one_line`; `limits.rs`
- `crates/crypto/src/working.rs` `MacLabel`, `DekRule`, `ScopeRule`; `handle.rs` `MacKey::verify`, which takes whole tags only; `tests.rs` known answers
- `crates/mime/src/read.rs`, `bodies.rs` `Bodies::decoded`, `described.rs` `fields`, `unfolded`; `authentication.rs` as the model of a small reader with its target
- `fuzz/fuzz_targets/authentication_results.rs`, `fuzz/tests/seeds.rs` `derived_seeds`, `docs/testing.md` Fuzzing

## Tasks & Acceptance

**Execution:**
- [ ] `crates/types` -- `DeliveryId`, if story 5.2 did not bring it yet; the token without its MAC check; limits
- [ ] `crates/crypto` -- the label with its known answer; a MAC of 16 bytes, made and checked
- [ ] `crates/mime` -- the reader and the table of other formats
- [ ] `crates/mime/tests/fixtures` -- reports in the shapes of Postfix, Exim, Exchange and Gmail, one in UTF-8, one of each row of the table; addresses of `example.org` only
- [ ] tests -- each row of the matrix; every row of the table iterated, each with a fixture; cost on hostile reports
- [ ] `fuzz` -- targets `bounce_token` (what is read is written the same, no input is verified under a fresh key) and `delivery_report` (limits held, answers on one line); seeds derived from the fixtures; `docs/testing.md`
- [ ] `CHANGELOG.md`

**Acceptance Criteria:**
- Given any local part of up to 64 bytes, when it is read as a token, then it is written back as itself in lowercase and without quotes, or is refused
- Given any bytes, when they are read as a report, then no text of a returned message is in the result
- Given a new row in the table of formats, when it has no fixture, then a test fails

## Implementation Notes

## Spec Change Log

## Review Triage Log

## Design Notes

- **Order.** It needs no other story: `DeliveryId` is one line, which whoever comes first adds. It can be built beside 5.1, 5.2 and 5.4.
- **128 bits** are out of reach of guesses, and keep the local part short for servers that log or cut long ones. A domain of up to 207 characters still fits an address of 254.
- **The id shows.** It is allocated in order, so whoever gets two messages learns how many went between. Story 5.9 records it in the threat model.
- **The label** is for bounces alone: the tokens of 5.12 have their own, so that neither opens the other.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh fuzz` -- expected: exit 0
