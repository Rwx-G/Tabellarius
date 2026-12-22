---
title: 'Story 2.9, part 1: Read the structure of a message within limits'
type: 'feature'
created: '2026-12-22'
status: 'done'
baseline_commit: 'd559ee1'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-2-context.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Delivery needs what a message says about itself (thread, headers, structure), and a hostile message must not cost more than its size to read.

**Approach:** Add the pure crate `mime` over `mail-parser`: one function reads a message within the limits of `types::limits` and returns what it found and whether it stopped at a limit. The rest of story 2.9 (the crate `delivery`, the mail tables) follows once accounts exist (2.5).

## Boundaries & Constraints

**Always:**
- **Total:** every input gives a result, an empty one and one without headers included. No error, no panic, no recursion on the input.
- **Limits:** the one parser is built from `types::limits`: 32 parts deep, 1,000 parts, encoded nesting 3, as spike S6 measured them. Only leaf parts are walked, and decoded bytes are charged to a budget of twice the size of the message. Header values kept are capped in number and in bytes.
- **Partial results:** a message past a limit is mail like any other (owner, 2026-12-22): the result says which limit stopped the reading, and holds what was read before it. It never says a message is whole when it is not.
- **What is read:** `Message-ID`, `In-Reply-To` and `References` as normalized identifiers; the base subject for threading (reply and forward prefixes and list tags removed as RFC 5256 section 2.1 defines, compared case-insensitively); `Date`; `From`, `Sender`, `Reply-To`, `To`, `Cc`, `Bcc` and the decoded subject; the size; the tree of parts with type, charset, encoding, disposition, file name, content id and the byte range of each part in the message, so that a reader gets a part without parsing again; whether it has an attachment; a short preview of the text.
- **Text:** every decoded text is valid Unicode on one line, without the characters `types::text` refuses; what does not decode is replaced, never dropped silently.
- **Duplicates:** when a header that must be unique appears twice, one rule decides, it is documented, and the result says that it happened: the sender checks of epic 4 need it.

**Never:** no clock, no I/O, no async, no HTML cleaning (2.9 stores, epic 4 and 8 render), no dependency besides `mail-parser` (exact pin `=1.0.6`), no change of the message bytes, no text of a message in a log or an error.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Ordinary mail | plain, alternative, mixed with attachments | complete tree, ranges give back the bytes of each part | N/A |
| Empty, no header, no body, headers only | bytes | a result with nothing in it | N/A |
| Limits | 32 and 33 deep; 1,000 and 1,001 parts; encoded nesting 3 and 4 | whole; stopped, naming the limit | N/A |
| Cyclic `message/rfc822` | the shapes of spike S6 | stops at the limit within the budget | N/A |
| Encoded text | RFC 2047 words, RFC 2231 names, raw UTF-8 (SMTPUTF8), unknown charset, broken base64 | decoded, or replaced | N/A |
| Thread headers | folded, comments, no angle brackets, hundreds of references, identifiers of 10 kB | normalized, the first and the latest kept within the cap | N/A |
| Subject | `Re: Fwd: [list] Re[2]: x (fwd)`, only prefixes, empty | `x`; empty; empty | N/A |
| Control and bidirectional characters | in a subject or a file name | one safe line | N/A |
| File name | path separators, `..`, NUL | kept as text, never as a path; the type says so | N/A |

</frozen-after-approval>

## Code Map

- `spikes/s6-mailauth/VERDICT.md` (section Hostile MIME) and its case generators -- the measured limits and the guard to build.
- `crates/types/src/{limits,text}.rs` -- limits, one-line rule; NFR-17 gives the defaults.
- `layers.toml` -- `mime` is an L1 crate: it depends on `types` and on nothing else of the workspace. Its pure list says what it may link.
- `crates/dns/src/answer.rs`, `crates/config/src/value.rs` -- the style of a pure module and of its tests.
- `fuzz/` -- how a target, its seeds and its dictionary are added; `scripts/check.sh` finds the targets.
- `.gitattributes` -- `*.eml` fixtures are byte-exact.

## Tasks & Acceptance

**Execution:**
- [x] `crates/types/src/limits.rs` -- the limits above, each with its source.
- [x] `crates/mime` -- the crate, its layer row, commit scope and Stack row where the policy tests ask for them.
- [x] Tests -- one per matrix row; `.eml` fixtures written for this project (RFC 2606 names only); properties: the ranges of the leaves lie inside the message and do not overlap, the decoded bytes stay within the budget, a second reading is equal.
- [x] `fuzz` -- a target asserting those properties, with seeds from the fixtures.
- [x] A measure of the time and memory for a 50 MB message and for the worst S6 shapes, reported in the Implementation Notes.
- [x] Spine: the S6 result says that a message past a limit is refused at DATA (5.6.0): correct it to the owner's decision. `CHANGELOG.md` only if a user can see the change; `docs/testing.md`.

**Acceptance Criteria:**
- Given any bytes up to the maximum message size, when they are read, then a result comes back whose cost grows at most linearly with their size.
- Given `sh scripts/check.sh`, when it runs, then it exits 0.

## Implementation Notes

- `mime::read(bytes)` returns a `Message`; `mime::Bodies` gives the header, the raw body or the decoded body of a part from its place in the tree, without parsing again, within one budget of twice the size.
- Encoded messages (`message/rfc822` in base64 or quoted-printable) are opened by the crate, not by `mail-parser`: the parser decodes them before anything can be charged. The limits and their boundaries are those of S6. The ranges of the parts of such a message count in the decoded body of the part that holds it (`Source::DecodedBody`), not in the bytes received.
- Three levels of quoted-printable around a large text pass the budget of twice the size (base64 never does): the innermost message then stays closed and the result names `DecodedBytes`.
- Header limits: `mail-parser` 1.0.6 has three, set from `types::limits` and reported as `HeaderFields`. They hold per source. The fields past a limit are skipped and the parts after are still found, without the type a skipped `Content-Type` gave.
- **Memory:** no limit of the parser bounds the sum of the headers. It copies the parameters of `Content-Type` and `Content-Disposition` that do not decode or are extended (RFC 2231, up to 21 times their length), the name of a parameter for each language it is given (the square of its length), and field names that are not UTF-8 (3 times). `growth.rs` counts, in one pass before each parse, what each field may take. A field that may take more than `MIME_HEADER_FIELD_GROWTH_MAX` times its length is hidden from the parser in a message of any size; then the most expensive ones are, until the others fit in `MIME_HEADER_TEXT_MAX_BYTES`. Values, bodies and the preview are read from the bytes as they were. The part keeps its place without its type, and the result names `HeaderValues`. The cheaper fields stay wherever they are in the message, so a short honest one survives a flood of expensive ones. After more than 24 MiB of fields that cost as much as it does, an honest one is hidden too.
- **Hiding** changes one or two bytes of a name, in a copy of the message or in the decoded body, so every offset stays right. The pass knows nothing of where headers end, so a name may stand on the line of a boundary (`--b \xff:`). What is written over is never part of a boundary, which is UTF-8 after two dashes: the first letter of a name, or bytes that do not decode. The one thing it can do is end a boundary that has a colon: the result then names `HeaderValues`. Tests compare messages read with and without hiding, and `tests/support/properties.rs` compares the parts of every whole message with those the parser finds alone.
- The list of what is hidden takes five bytes for each byte written, in vectors sized before they are filled. Names too short to matter (as many as are read take less than a quarter of the limit) are not counted, so a flood of them makes no list.
- **Time:** three things in the parser or here read far ahead from many places. A boundary that decodes to line breaks is compared with all that follows each line of dashes: the parser is asked for the boundary of any field that could have one, and the field is hidden. A start of an encoded word without an end is looked at for a thousand bytes: each counts as 256 bytes in the sum above. Brackets with quotes and escapes follow one rule in `addresses.rs` and `scan.rs`, which makes the pass over them linear.
- This replaces the ladder of lengths and parts, which could not hold a field whose cost is the square of its length, and cut honest headers with the others.
- The count is checked against the memory the parser takes, on the worst fields known and on random ones, in a process of its own (`/proc`): a counting allocator needs `unsafe`, which the workspace allows in `vfs` only (AD-15). The fuzz target has one. The first measure found what the count had missed: the parser keeps the two buffers it decodes in until the end of the parse, 12 bytes for each byte of the longest field, so 12 MiB at most.
- The parser is told to ignore every header name it knows, not only those it parses. A test reads the names from the parser, so a version that knows more fails.
- The encoded messages of a source are now decoded once it is parsed and it is dropped then. Before, a source stayed as long as a message in it waited.
- **Larger messages:** the 128 MiB hold for the default size limit. The part for encoded messages follows the size, up to twice of it.
- The parser also drops the parameters of a `Content-*` header past the thousandth without a flag: the result then names `HeaderValues`. The check counts `=` and apostrophes, so a value with more than a thousand of them names it for nothing.
- Addresses are cut out of the raw header here (`addresses.rs`): the parser joins what stands apart, so `<ceo@bank.co> <m>` gave `ceo@bank.com`. An address is one piece of the header with a local part, one `@` and a domain; with two angle brackets, or a comment, a route, white space, a control character or one that shows nothing (`types::text::shows_nothing`) in it, there is none, and no name either. The mailbox keeps its place, so that a second sender does not disappear. The parser only decodes the names shown.
- An address without a domain (`<root>`) is no address: nobody can answer it, and no check of a sender applies to it. It is the name of the mailbox when there is no other, so `ENVELOPE` can show it.
- `Message-ID` and `Content-ID` give the first identifier in brackets, or the whole value when it has neither a bracket nor white space.
- The preview is read by the crate, from the first 256 KiB of each candidate (`MIME_PREVIEW_SOURCE_MAX_BYTES`). `has_attachment` follows the rule written on the field.
- File names (`file_name.rs`): each parameter is found here and given to the parser alone, since it joins the sections of `filename*` to the text of `filename` and misses a name beside a comment. A name is found wherever some reader may see it. `Part::file_names_differ` says that another one may be taken: two names differ, or one without quotes holds a space or a parenthesis, where readers cut it in different places. It is a field of its own: `repeated` is about headers, and such names are in ordinary mail.
- A type without a subtype, or with a character that shows nothing in it, gives `text/plain` (the fuzz target found `message/rfc822` followed by a form feed, which the crate named a message and the parser did not open), except `multipart`, which the parser opens: it gives `multipart/mixed`.
- Dates: the parser folds a zone that is out of range into one that is not, so the raw zone is checked.
- Duplicates: the last occurrence counts, as DKIM signs from the last one up (RFC 6376, section 5.4.2). `Message::repeated` names the headers, `Part::repeated` marks a part whose `Content-*` headers repeat.
- An identifier or an address past its limit is left out, never cut: a cut one could be another.
- Charsets of several bytes per character other than UTF-8 and UTF-16 are read as UTF-8: Shift_JIS, GB18030, Big5 and EUC are mostly replaced by U+FFFD; ISO-2022-JP is made of ASCII and gives ordinary letters that mean nothing. `mail-parser` needs `encoding_rs` for them (`full_encoding`), a dependency this story may not add. Open for the owner.
- Every guard was broken once and a test failed, or, for the check in `Bodies` against a tree that goes round in circles, ran without end and filled its memory.
- Measured by `crates/mime/tests/cost.rs` (release build, CI image, December 2026), each message in a process of its own; the memory excludes the message:

  | Message | Size, MB | Read, ms | Memory, MB | Stopped by |
  | --- | --- | --- | --- | --- |
  | a text | 50.0 | 28.4 | 0.2 | whole |
  | a base64 attachment | 49.3 | 32.2 | 0.3 | whole |
  | messages in base64, 3 deep | 47.8 | 112.5 | 60.3 | whole |
  | a text of white space | 50.0 | 34.5 | 0.3 | whole |
  | a base64 text with stray bytes | 50.0 | 30.2 | 0.2 | whole |
  | HTML without text | 50.0 | 27.7 | 0.2 | whole |
  | HTML never closed | 50.0 | 27.1 | 0.3 | whole |
  | message/rfc822 chain | 27.8 | 24.1 | 0.4 | Depth |
  | multipart chain | 36.8 | 40.2 | 0.7 | Depth, Parts |
  | nested multiparts | 47.8 | 153.2 | 0.3 | Depth |
  | many parts | 51.1 | 63.7 | 0.8 | Parts |
  | one header of short fields | 50.0 | 34.4 | 4.1 | HeaderFields |
  | one header of names that do not decode | 50.0 | 34.1 | 4.1 | whole |
  | one header of parameters | 50.0 | 33.4 | 4.7 | whole |
  | one header of extended parameters | 50.0 | 62.2 | 0.4 | whole |
  | one header of parameters that do not decode | 50.0 | 82.4 | 49.9 | HeaderValues |
  | addresses | 50.0 | 27.9 | 1.3 | HeaderValues |
  | nested comments in addresses | 50.0 | 27.8 | 1.3 | HeaderValues |
  | references | 50.0 | 28.4 | 1.3 | HeaderValues |
  | references never closed | 50.0 | 29.4 | 1.4 | HeaderValues |
  | comments never closed | 50.0 | 29.1 | 1.3 | whole |
  | encoded words | 50.0 | 28.3 | 1.3 | HeaderValues |
  | subject prefixes | 50.0 | 28.4 | 1.3 | HeaderValues |
  | header fields of three bytes | 50.0 | 239.0 | 2.6 | HeaderFields |
  | the same in a base64 message | 49.3 | 217.5 | 38.6 | HeaderFields |
  | the same in messages in base64, side by side | 49.3 | 341.6 | 38.7 | whole |
  | the same in the parts | 49.3 | 230.6 | 3.4 | HeaderFields |
  | names that do not decode in the parts | 49.3 | 134.5 | 76.4 | whole |
  | parameters in the parts | 49.1 | 211.1 | 58.0 | HeaderFields |
  | parameters that do not decode in the parts | 49.3 | 151.0 | 49.0 | HeaderValues |
  | the same in short headers | 50.0 | 142.7 | 70.0 | Parts, HeaderValues |
  | the same in as many parts as are read | 50.0 | 144.3 | 70.0 | Parts, HeaderValues |
  | the same, as much as is read | 50.0 | 139.5 | 70.0 | Parts, HeaderValues |
  | the same in a message in quoted-printable | 49.0 | 152.5 | 69.0 | Parts, HeaderValues |
  | the same twice in quoted-printable | 48.0 | 191.7 | 96.0 | Parts, HeaderValues |
  | the same after texts that grow | 48.0 | 233.4 | 104.3 | Parts, HeaderValues |
  | texts that grow | 7.9 | 70.8 | 47.1 | whole |
  | base64 words in an extended parameter in the parts | 49.3 | 143.1 | 49.0 | HeaderValues |
  | UTF-8 in an extended parameter in the parts | 49.3 | 151.4 | 60.8 | HeaderValues |
  | sections that do not decode in the parts | 49.3 | 125.5 | 59.7 | HeaderValues |
  | a plain parameter that does not decode in the parts | 49.3 | 150.9 | 75.5 | HeaderValues |
  | escaped text in the parts | 49.3 | 211.1 | 63.9 | HeaderValues |
  | escaped text without quotes in the parts | 49.3 | 215.3 | 77.5 | HeaderValues |
  | comments in the parts | 49.3 | 177.0 | 49.1 | HeaderValues |
  | names in capitals in the parts | 49.3 | 182.0 | 76.4 | HeaderValues |
  | a folded parameter in the parts | 49.3 | 354.2 | 67.3 | HeaderValues |
  | languages in the parts | 50.0 | 146.5 | 53.1 | HeaderValues |
  | texts as long as those kept | 24.7 | 97.0 | 29.5 | Parts |
  | a name copied for each language in the parts | 49.9 | 123.5 | 49.8 | HeaderValues |
  | the same name, twice in quoted-printable | 48.1 | 171.3 | 95.9 | HeaderValues |
  | headers that end at a folded blank line | 50.0 | 135.3 | 70.0 | Parts, HeaderValues |
  | the same headers, twice in quoted-printable | 48.0 | 193.8 | 96.0 | Parts, HeaderValues |
  | known names whose value does not decode | 49.3 | 17.2 | 1.3 | whole |
  | the same values, twice in quoted-printable | 47.2 | 89.4 | 95.4 | whole |
  | HTML without text in a charset of one byte | 50.0 | 27.3 | 0.3 | whole |
  | the same HTML, twice in quoted-printable | 48.0 | 119.5 | 96.1 | whole |
  | HTML without text that does not decode | 50.0 | 27.0 | 0.3 | whole |
  | names of senders that do not decode | 50.0 | 26.4 | 1.4 | HeaderValues |
  | one sender in many pieces | 50.0 | 29.5 | 1.3 | HeaderValues |
  | a boundary of line breaks | 50.0 | 112.0 | 51.7 | HeaderValues |
  | a boundary of line breaks in encoded words | 50.0 | 110.0 | 50.5 | HeaderValues |
  | boundaries that start alike | 50.0 | 51.1 | 0.5 | whole |
  | brackets behind escaped quotes | 50.0 | 27.3 | 0.5 | whole |
  | brackets and comments with a quote | 50.0 | 27.8 | 0.6 | whole |
  | what looks like encoded words | 50.0 | 29.0 | 0.5 | whole |
  | words that never end in the parts | 49.3 | 128.1 | 49.2 | HeaderValues |
  | words that never end in a file name in the parts | 49.3 | 132.6 | 49.0 | HeaderValues |
  | words that never end in a boundary in the parts | 49.3 | 125.7 | 49.2 | HeaderValues |
  | semicolons in the parts | 49.3 | 200.4 | 50.1 | HeaderValues |
  | file names in the parts | 49.3 | 173.7 | 50.1 | HeaderValues |
  | file names written in two ways in the parts | 49.3 | 175.7 | 49.5 | HeaderValues |
  | sections of a file name in the parts | 49.3 | 142.4 | 50.2 | HeaderValues |
  | file names that do not decode in the parts | 49.3 | 121.6 | 49.2 | HeaderValues |
  | the same names, twice in quoted-printable | 47.2 | 173.5 | 95.4 | HeaderValues |
  | accents and an escape in the parts | 49.3 | 154.0 | 63.8 | HeaderValues |
  | names of one byte on folded lines | 50.0 | 32.6 | 0.3 | whole |
  | names that are hidden on folded lines | 50.0 | 122.4 | 60.8 | whole |
  | the same names after texts that grow | 48.0 | 321.1 | 97.3 | HeaderValues |
  | all of it: copies, kept texts and hidden lines | 48.0 | 361.5 | 99.0 | Parts, HeaderValues |
  | lines that are all hidden | 50.0 | 251.3 | 66.7 | whole |
  | names in a text that do not decode | 50.0 | 116.6 | 59.7 | whole |
  | text in Latin-1 | 50.0 | 31.4 | 0.2 | whole |
  | bytes that are not a text | 50.0 | 64.9 | 49.9 | whole |
  | encoded words in a parameter in the parts | 49.3 | 144.7 | 49.9 | HeaderValues |
  | lines that look like boundaries | 50.0 | 1077.4 | 0.3 | whole |
  | dashes | 50.0 | 32.6 | 0.3 | whole |

  The worst takes 106 MB. A message whose fields are hidden is copied for its parse, which is the 50 MB most of the lines above 49 MB show.

## Spec Change Log

- 2026-12-22, version of the parser: the frozen text pinned `mail-parser` `=1.0.4`. The orchestrator approved `=1.0.6`, there too, the first version with limits on headers, which replaces a scan of the source this story had written. No crate enters the graph.
- 2026-12-22, after the review: the pass that bounds the memory of the headers hides the fields that cost too much instead of lowering the limits of the parser on every header, and its count is checked against measured memory.
- 2026-12-22, after the review: a `cost` tier runs `cost.rs` every night, and a policy test requires that every tier of `scripts/check.sh` is documented and run by a workflow.
- 2026-12-22, after the second look: hiding a field leaves the lines of boundaries; three quadratic headers are bounded; an address has a domain; the fuzz crate takes `mail-parser`, at the version of the workspace, to compare the parts with.

## Review Triage Log

Loop 1 (2026-12-22): Blind Hunter (B), Edge Case Hunter (E), Verification Gap (V). Everything is patched but the last row.

| Finding | Decision |
| --- | --- |
| E1, E2, E13, V11, B4: four messages whose reading takes far more memory than the bound (a parameter name copied for each language, headers that end at a folded blank, header names kept raw, a preview without text) | patch: the count is checked against what is really allocated, in the tests and in the fuzz target |
| B1, E4: an address nobody wrote, joined from two or trimmed | patch: no address |
| V1: the headers of an attached message could replace those of the mail | patch: test |
| E5, E6, V7: identifiers and addresses cut, or made equal | patch |
| B2, B3, B6, E7: previews that are empty, or that hold dots nobody wrote | patch |
| B7, B8, E8, V5, B15: what is an attachment | patch, with the rule written down |
| B9: the marks of right-to-left text shown as U+FFFD | patch |
| B10, E9, B14, V8: file names | patch |
| B11, V3: the budget of decoded bytes | patch |
| B5, E3: a subtraction that underflows | patch |
| B13: identifiers without brackets | patch |
| E10, E11: dates that are none | patch |
| E12: a base subject past its bound | patch |
| V2, V10: bounds no tier checks | patch: a tier of the nightly job |
| V4, V6, V9, B16 and the minor ones: behavior without a test | patch |
| B12: ISO-2022-JP and the other charsets that need `encoding_rs` | patch of the note; the charsets themselves wait for the owner, who decides on the dependency |

Loop 2 (2026-12-22): a second look (S) at the rewritten reader.

| Finding | Decision |
| --- | --- |
| S1, S4, S5: three headers whose reading is quadratic (a boundary that decodes to line breaks, brackets behind escaped quotes, words that look encoded) | patch, with a shape of each in the `cost` tier |
| S2: a boundary line hidden with the fields, so a part is lost and the message is said to be whole | patch: the parts are the same with and without hiding, or the limit is named |
| S3, S11, S12: memory the count leaves out, its own lists included | patch |
| S6, S7, S8: an address that hides another, holds what nobody sees, or is none | patch: no address |
| S9: file names that differ or that a comment hides | patch |
| S10: a quoted `@` in a name alone | patch with S8 |
| S10: the flags of the parser on parts that never end, a part without a body | reject: nobody reads them, and the bytes are stored whole |

## Design Notes

- **Consumers:** `delivery` (thread choice, stored metadata), `imap` (`BODYSTRUCTURE`, `ENVELOPE`, epic 3), `jmap`, `spam`, `search`. Expose data, not the types of `mail-parser`, so that a fork or a replacement stays inside this crate.
- **Working rules.** The orchestrator owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash and `TABELLARIUS_TARGET_VOLUME` set to the volume named in the brief, and do not edit a script while it runs. Files stay LF, without U+2014 or emoji. Nothing is deferred: finish it or report it.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `sh scripts/check.sh audit` -- expected: exit 0
