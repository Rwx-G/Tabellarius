---
title: 'Story 5.9a: Write and read bounce tokens, and read delivery reports'
type: 'feature'
created: '2026-12-31'
status: 'done'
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
- **What a report gives:** the reporting server, and for each recipient `Original-Recipient`, `Final-Recipient`, `Action`, `Status`, `Remote-MTA`, `Diagnostic-Code` with its type. Address types `rfc822` and `utf-8`, the UTF-8 forms decoded. `Original-Recipient` is given as written and, beside it, decoded from xtext. Unknown fields are ignored; the first of a repeated one counts, but a second `Final-Recipient` begins another recipient. It also says whether it is a standard part or a row of the table.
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
- [x] `crates/types` -- `DeliveryId`, if story 5.2 did not bring it yet; the token without its MAC check; limits
- [x] `crates/crypto` -- the label with its known answer; a MAC of 16 bytes, made and checked
- [x] `crates/mime` -- the reader and the table of other formats
- [x] `crates/mime/tests/fixtures` -- reports in the shapes of Postfix, Exim, Exchange and Gmail, one in UTF-8, one of each row of the table; addresses of `example.org` only
- [x] tests -- each row of the matrix; every row of the table iterated, each with a fixture; cost on hostile reports
- [x] `fuzz` -- targets `bounce_token` (what is read is written the same, no input is verified under a fresh key) and `delivery_report` (limits held, answers on one line); seeds derived from the fixtures; `docs/testing.md`
- [x] `CHANGELOG.md`

**Acceptance Criteria:**
- Given any local part of up to 64 bytes, when it is read as a token, then it is written back as itself in lowercase and without quotes, or is refused
- Given any bytes, when they are read as a report, then no text of a returned message is in the result
- Given a new row in the table of formats, when it has no fixture, then a test fails

## Implementation Notes

- **Verified or not.** `BounceToken` (`types::bounce`) has no accessor for its `DeliveryId`. `BounceToken::verified` gives it when the check it is handed accepts the MAC, so `types` needs no key. The check is `MacKey::verify_short`, which like `MacKey::sign_short` is there for any key and any label. A caller could hand over a check that accepts everything: the shape prevents forgetting, not intent.
- **Base32.** One codec in `types::id` for any number of bytes, private to the crate. The 256-bit ids stand on it with their own errors.
- **Known answers.** `crates/crypto/tests/kat/kat.py` computes the key of the new label and a whole token. The label of the greylist was missing from the script and is there now.
- **Which part.** The first status part that is a direct child of the outermost multipart counts. One that says nothing, or cannot be decoded, is a report without recipients.
- **Whole or not.** `DeliveryReport::is_whole` is false when a limit left something out and when no boundary follows the status part. The last recipient of a part that is cut is dropped unless an empty line ended it. A returned message that is long or cut changes nothing.
- **Left out or cut.** An answer that is too long is cut. An address or a host that is too long, or that is not exactly one line, is left out: altered, it could be somebody else's.
- **xtext.** Postfix decodes `Original-Recipient`, others leave it encoded, and nothing tells which. So `original` has it as written and `original_decoded` what it stands for as xtext, when it is valid xtext that encodes something. Whoever looks for a recipient compares both. `a+2026@example.org` has a decoded form too, `a 26@example.org`, which is nobody's.
- **Formats.** A row says which header field and which opening it needs, what stands before the recipients, around an address, before a reply and around a code, and what the copy starts with, from where nothing is read. A reply that a row recognises has the type `smtp`; any other answer has none, and qmail's own code (`(#5.1.1)`) is the `Status`. Only a message that is one `text/plain` is compared with the rows.
- **Exim** leaves out of `X-Failed-Recipients` the addresses it hides from the sender, so the field only marks the format and the recipients come from the text. An address it does not disclose is a failure without an address. The versions that write a standard part are read by that part.
- **Fixtures** are written by hand, not captured: those of Postfix, Exim and qmail after their sources, those of Exchange and Gmail after no source at all. How far real servers differ is not measured. They are read by the tests of `mime` and `spam` that go through every fixture, and are seeds of `mime_message` too.

## Spec Change Log

- 2026-12-31, from the spec of story 5.12: the MAC of 16 bytes and its check are methods of `MacKey` rather than of the label, for 5.12 uses them with a random key, and the base32 codec takes any length (35 bytes there). Nothing else changes.
- 2026-12-31, from the independent review, in **What a report gives**: xtext is of `Original-Recipient` alone (RFC 3461, 6.3 e), which is given in both forms; a second `Final-Recipient` begins another recipient; the report says what it was read from, for story 5.9b.

## Review Triage Log

Independent review of 2026-12-31, against the sources of Postfix, Exim 4.80, 4.84 and 4.96, and the text of QSBMF.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | `Final-Recipient` is never xtext, and Postfix writes `Original-Recipient` decoded: `jane+3Dprinter@` was lost | patch | The last address is as written; the original is given as written and decoded |
| 2 | Nothing says whether a report is a standard part or a text | patch | `ReportSource` |
| 3 | The answer may name an address the sender never wrote to | patch | Its documentation says so |
| 4 | The lines of Exim that name the alias were part of the answer | patch | They give `original`, by prefixes in the row |
| 5 | The fixture of Postfix had xtext, and a failure beside a delay, which it never writes | patch | Both are in tests with made-up reports; `docs/testing.md` says what the fixtures are |
| 6 | Exim 4.84 with `EXPERIMENTAL_DSN` has no empty line between recipients; a line of blanks was a fold | patch | A second `Final-Recipient` begins a recipient, and such a line ends one |
| 7 | An address without a type, brackets before a comment, `+20`, bytes that are no UTF-8, the final dot of Gmail | patch | Each read as the finding asks, but for the bytes, which leave the address out |
| 8 | The check of long messages never ran, and no random test looked for the returned message | patch | It runs on those of the limits; each random report returns a message no word of which may be read |
| 9 | Two comments were false | patch | Exim 4.96 can write a second `Remote-MTA`, and a default 4.84 still writes the text |

## Design Notes

- **Order.** It needs no other story: `DeliveryId` is one line, which whoever comes first adds. It can be built beside 5.1, 5.2 and 5.4.
- **128 bits** are out of reach of guesses, and keep the local part short for servers that log or cut long ones. A domain of up to 207 characters still fits an address of 254.
- **The id shows.** It is allocated in order, so whoever gets two messages learns how many went between. Story 5.9 records it in the threat model.
- **The label** is for bounces alone: the tokens of 5.12 have their own, so that neither opens the other.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh fuzz` -- expected: exit 0
