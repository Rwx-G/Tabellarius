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
- **Time:** three things in the parser or here read far ahead from many places. A boundary that decodes to line breaks is compared with all that follows each line of dashes: the parser is asked for the boundary of any field that could have one, and the field is hidden. A start of an encoded word without an end is looked at for a thousand bytes: each counts as 256 bytes in the sum above. Brackets with quotes and escapes follow one rule in `addresses.rs` and `scan.rs`, which makes the pass over them linear. A fourth is in the parser alone: at each quote in a list of addresses it looks for the end of a quoted local part, and a bare carriage return after a backslash makes that search miss the quotes the parser itself stops at. Such a carriage return, which says nothing, is left out of what the parser is given.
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
- File names (`file_name.rs`): each parameter is found here and given to the parser alone, since it joins the sections of `filename*` to the text of `filename` and misses a name beside a comment. A name is found wherever some reader may see it. `Part::file_names_differ` says that another one may be taken: two names differ, or the one there is is not well written and readers do not agree on it. Without quotes, white space or a character that RFC 2045 wants in quotes is where some cut it. In sections, some stop at a number that is missing, and some look for a charset in each. Any name may end at a NUL for some, and what is left of an encoded word may be decoded by others. Encoded words without quotes raise nothing: many senders write them so, and nothing in one hides the rest of the name. It is a field of its own: `repeated` is about headers, and some of these names are in ordinary mail.
- A type without a subtype, or with a character that shows nothing in it, gives `text/plain` (the fuzz target found `message/rfc822` followed by a form feed, which the crate named a message and the parser did not open), except `multipart`, which the parser opens: it gives `multipart/mixed`.
- Dates: the parser folds a zone that is out of range into one that is not, so the raw zone is checked.
- Duplicates: the last occurrence counts, as DKIM signs from the last one up (RFC 6376, section 5.4.2). `Message::repeated` names the headers, `Part::repeated` marks a part whose `Content-*` headers repeat.
- An identifier or an address past its limit is left out, never cut: a cut one could be another.
- Charsets of several bytes per character are read since 2026-12-23, by `encoding_rs` through the feature `full_encoding` of `mail-parser`; before, they were read as UTF-8. So are IBM866, x-mac-cyrillic and x-user-defined, of one byte, which the feature adds. Every other label the parser knows gives the text it gave: each was compared, with the feature and without, on every pair of bytes and on random text. The parser reads UTF-7 by itself and did so before.
- What the feature reads otherwise than it is written is corrected in `crates/mime/src/charset.rs`:
  - The labels the WHATWG does not decode on purpose (ISO-2022-KR, ISO-2022-CN, HZ) would give one U+FFFD for a whole text, so `filename*=iso-2022-kr''evil.exe` would lose its name. They are read as UTF-8, like a charset nobody knows: a text in ISO-2022-KR or HZ shows the letters it is written with, and not the ones they stand for.
  - A byte order mark of UTF-16 at the start of a text in another charset does not make it UTF-16, in a body or in a header. It would hide the ASCII after it.
  - In ISO-2022-JP, ASCII after an escape is something else until the next one. A body starts each line in ASCII, where RFC 1468 has it end. In a header, encoded words in a row with the same label are one text, and the next one goes on where the first stopped; one with another label starts in ASCII. The end of a file name too long to be decoded whole starts in ASCII too.
  - A few names that mail has and the standard has not (`cp932`, `iso-2022-jp-ms`) are those of a charset the parser knows: the table `ALIASES`, which says where each comes from.
- Which charset the parser takes has one answer in each place, and random hostile values compare it with the parser: it starts a value again at a backslash, takes a charset after a fold or in the place of the language, and lets one parameter leak into the next.
  - The words of a subject and of a name are found as the parser finds them (`words.rs`). Only those it would misread are written again for it, in UTF-8.
  - A file name is read and decoded here, from what is written (`parameters.rs`). Encoded words in a row are one text, as in a subject. The charset is that of the first section (RFC 2231): the parser takes an apostrophe in a later one for the end of another. An escape that is none stays as it is written and the others are decoded, where the parser would decode none. As many bytes are decoded as `DECODED_MAX_BYTES` says; of a longer name both ends are, and `HeaderValues` is named.
  - A boundary is left to the parser, which is asked twice: when it is another text with charsets nobody knows in the place of those of several bytes, its field is hidden and `HeaderValues` is named. So is one that names such a charset in a field longer than `MIME_HEADER_VALUE_MAX_BYTES`, which is not parsed twice more.
  - A `charset` that the parser lost is asked of it again in the same way, up to the same length.
  - The property that nothing is lost for a label alone is in `tests/support/properties.rs`: a message that is whole is read once more with the labels nobody decodes made unknown, and both readings are the same.
- In the others, a byte that is wrong never takes the ASCII after it when that is a quote, an angle bracket, a space, a line end or a separator of parameters: none of these is in a character of several bytes. It may take what the second byte of a character may be: a letter, `@`, `[`, a backslash, `|`, and a digit in GB18030.
- A byte becomes three at most in each of them. That holds for ASCII too, in ISO-2022-JP (katakana of one byte), so the count of `growth.rs` for an extended parameter in ASCII goes from five times its length to seven. No limit moved, and fewer of these parameters fit in `MIME_HEADER_TEXT_MAX_BYTES`. The buffers the parser decodes the longest field in are beside that sum. `encoding_rs` asks for room for the longest text beside the one that is there, so they take 21 times the length of the field at most instead of twelve, and `MIME_HEADER_BLOCK_MAX_BYTES` bounds that length: the worst message went from 106 to 117 MB, of the 134 allowed.
- Every guard was broken once and a test failed, or, for the check in `Bodies` against a tree that goes round in circles, ran without end and filled its memory.
- Measured by `crates/mime/tests/cost.rs` (release build, CI image, December 2026), each message in a process of its own; the memory excludes the message:

  | Message | Size, MB | Read, ms | Memory, MB | Stopped by |
  | --- | --- | --- | --- | --- |
  | a text | 50.0 | 26.9 | 0.3 | whole |
  | a base64 attachment | 49.3 | 30.1 | 0.3 | whole |
  | messages in base64, 3 deep | 47.8 | 110.3 | 60.4 | whole |
  | a text of white space | 50.0 | 33.0 | 0.4 | whole |
  | a base64 text with stray bytes | 50.0 | 25.8 | 0.3 | whole |
  | HTML without text | 50.0 | 25.6 | 0.3 | whole |
  | HTML never closed | 50.0 | 24.4 | 0.3 | whole |
  | message/rfc822 chain | 27.8 | 27.5 | 0.4 | Depth |
  | multipart chain | 36.8 | 44.8 | 0.9 | Depth, Parts |
  | nested multiparts | 47.8 | 152.6 | 0.5 | Depth |
  | many parts | 51.1 | 75.1 | 0.9 | Parts |
  | one header of short fields | 50.0 | 32.1 | 4.3 | HeaderFields |
  | one header of names that do not decode | 50.0 | 28.6 | 4.1 | whole |
  | one header of parameters | 50.0 | 30.0 | 4.7 | whole |
  | one header of extended parameters | 50.0 | 55.2 | 0.6 | whole |
  | one header of parameters that do not decode | 50.0 | 73.2 | 50.1 | HeaderValues |
  | addresses | 50.0 | 25.0 | 1.4 | HeaderValues |
  | nested comments in addresses | 50.0 | 26.5 | 1.4 | HeaderValues |
  | references | 50.0 | 26.2 | 1.4 | HeaderValues |
  | references never closed | 50.0 | 26.9 | 1.4 | HeaderValues |
  | comments never closed | 50.0 | 24.1 | 1.4 | whole |
  | encoded words | 50.0 | 26.0 | 1.4 | HeaderValues |
  | subject prefixes | 50.0 | 25.8 | 1.4 | HeaderValues |
  | header fields of three bytes | 50.0 | 229.6 | 2.6 | HeaderFields |
  | the same in a base64 message | 49.3 | 205.9 | 38.7 | HeaderFields |
  | the same in messages in base64, side by side | 49.3 | 320.6 | 38.7 | whole |
  | the same in the parts | 49.3 | 227.4 | 3.5 | HeaderFields |
  | names that do not decode in the parts | 49.3 | 114.8 | 76.6 | whole |
  | parameters in the parts | 49.1 | 141.9 | 57.8 | HeaderFields |
  | parameters that do not decode in the parts | 49.3 | 121.9 | 49.4 | HeaderValues |
  | the same in short headers | 50.0 | 144.0 | 70.2 | Parts, HeaderValues |
  | the same in as many parts as are read | 50.0 | 140.3 | 70.0 | Parts, HeaderValues |
  | the same, as much as is read | 50.0 | 143.8 | 70.1 | Parts, HeaderValues |
  | the same in a message in quoted-printable | 49.0 | 162.5 | 69.1 | Parts, HeaderValues |
  | the same twice in quoted-printable | 48.0 | 194.7 | 96.3 | Parts, HeaderValues |
  | the same after texts that grow | 48.0 | 260.2 | 104.1 | Parts, HeaderValues |
  | texts that grow | 7.9 | 92.1 | 47.1 | whole |
  | base64 words in an extended parameter in the parts | 49.3 | 146.5 | 49.1 | HeaderValues |
  | UTF-8 in an extended parameter in the parts | 49.3 | 149.8 | 60.6 | HeaderValues |
  | sections that do not decode in the parts | 49.3 | 127.4 | 59.7 | HeaderValues |
  | a plain parameter that does not decode in the parts | 49.3 | 150.5 | 75.7 | HeaderValues |
  | escaped text in the parts | 49.3 | 214.5 | 63.8 | HeaderValues |
  | escaped text without quotes in the parts | 49.3 | 211.9 | 77.7 | HeaderValues |
  | comments in the parts | 49.3 | 175.7 | 49.3 | HeaderValues |
  | names in capitals in the parts | 49.3 | 192.7 | 76.7 | HeaderValues |
  | a folded parameter in the parts | 49.3 | 353.2 | 67.5 | HeaderValues |
  | languages in the parts | 50.0 | 155.7 | 52.8 | HeaderValues |
  | texts as long as those kept | 24.7 | 105.4 | 29.6 | Parts |
  | a name copied for each language in the parts | 49.9 | 131.7 | 49.9 | HeaderValues |
  | the same name, twice in quoted-printable | 48.1 | 179.1 | 96.2 | HeaderValues |
  | headers that end at a folded blank line | 50.0 | 143.7 | 70.2 | Parts, HeaderValues |
  | the same headers, twice in quoted-printable | 48.0 | 198.6 | 96.3 | Parts, HeaderValues |
  | known names whose value does not decode | 49.3 | 16.7 | 1.4 | whole |
  | the same values, twice in quoted-printable | 47.2 | 88.3 | 95.6 | whole |
  | HTML without text in a charset of one byte | 50.0 | 28.2 | 0.3 | whole |
  | the same HTML, twice in quoted-printable | 48.0 | 123.1 | 96.2 | whole |
  | HTML without text that does not decode | 50.0 | 26.9 | 0.5 | whole |
  | names of senders that do not decode | 50.0 | 26.8 | 1.5 | HeaderValues |
  | one sender in many pieces | 50.0 | 27.4 | 1.4 | HeaderValues |
  | a boundary of line breaks | 50.0 | 120.8 | 51.9 | HeaderValues |
  | a boundary of line breaks in encoded words | 50.0 | 120.9 | 50.7 | HeaderValues |
  | boundaries that start alike | 50.0 | 47.5 | 0.5 | whole |
  | brackets behind escaped quotes | 50.0 | 26.7 | 0.3 | whole |
  | brackets and comments with a quote | 50.0 | 27.9 | 0.4 | whole |
  | quotes behind a bare carriage return | 50.0 | 28.8 | 1.6 | HeaderValues |
  | the same quotes in every list of addresses | 50.0 | 36.1 | 2.2 | HeaderFields, HeaderValues |
  | what looks like encoded words | 50.0 | 25.7 | 0.4 | whole |
  | words that never end in the parts | 49.3 | 132.4 | 49.2 | HeaderValues |
  | words that never end in a file name in the parts | 49.3 | 129.9 | 49.5 | HeaderValues |
  | words that never end in a boundary in the parts | 49.3 | 132.1 | 49.4 | HeaderValues |
  | semicolons in the parts | 49.3 | 208.7 | 50.3 | HeaderValues |
  | file names in the parts | 49.3 | 176.3 | 50.2 | HeaderValues |
  | file names written in two ways in the parts | 49.3 | 180.6 | 49.6 | HeaderValues |
  | sections of a file name in the parts | 49.3 | 137.5 | 50.4 | HeaderValues |
  | file names that do not decode in the parts | 49.3 | 119.6 | 49.2 | HeaderValues |
  | the same names, twice in quoted-printable | 47.2 | 157.2 | 95.2 | HeaderValues |
  | accents and an escape in the parts | 49.3 | 156.3 | 63.8 | HeaderValues |
  | names of one byte on folded lines | 50.0 | 37.3 | 0.5 | whole |
  | names that are hidden on folded lines | 50.0 | 114.2 | 61.0 | whole |
  | the same names after texts that grow | 48.0 | 320.2 | 97.4 | HeaderValues |
  | all of it: copies, kept texts and hidden lines | 48.0 | 400.8 | 99.1 | Parts, HeaderValues |
  | lines that are all hidden | 50.0 | 300.5 | 66.8 | whole |
  | names in a text that do not decode | 50.0 | 129.6 | 59.9 | whole |
  | text in Latin-1 | 50.0 | 32.9 | 0.3 | whole |
  | text in Shift_JIS | 50.0 | 29.2 | 1.0 | whole |
  | HTML without text in ISO-2022-JP | 50.0 | 41.7 | 0.8 | whole |
  | lines that are blank in ISO-2022-JP | 50.0 | 119.4 | 0.4 | whole |
  | a subject in ISO-2022-JP | 50.0 | 25.8 | 1.0 | HeaderValues |
  | a subject in charsets that are not decoded | 50.0 | 26.9 | 0.4 | HeaderValues |
  | katakana of one byte in the parts | 49.3 | 143.5 | 64.1 | HeaderValues |
  | the same katakana, twice in quoted-printable | 47.2 | 187.5 | 95.4 | HeaderValues |
  | escapes the parser takes out, that do not decode, in the parts | 49.3 | 124.8 | 49.2 | HeaderValues |
  | such fields that are read, in the parts | 49.3 | 191.9 | 96.0 | HeaderValues |
  | the same fields, after texts that grow | 47.7 | 296.6 | 113.7 | HeaderValues |
  | file names in such fields, after texts that grow | 47.7 | 312.5 | 116.6 | HeaderValues |
  | boundaries in such fields, after texts that grow | 47.7 | 249.4 | 103.8 | HeaderValues |
  | the longest boundaries that are looked at | 48.0 | 263.7 | 104.1 | Parts, HeaderValues |
  | katakana that is read, after texts that grow | 47.7 | 281.7 | 104.6 | HeaderValues |
  | charsets written in one that is not decoded, in the parts | 49.8 | 164.3 | 66.9 | HeaderValues |
  | the same charsets, after texts that grow | 48.0 | 266.9 | 104.0 | Parts, HeaderValues |
  | a file name in many encoded words in the parts | 49.3 | 174.6 | 54.7 | HeaderValues |
  | escapes alone in the parts | 49.3 | 151.2 | 51.3 | HeaderValues |
  | file names in GB18030 in the parts | 49.3 | 126.8 | 49.1 | HeaderValues |
  | bytes that are not a text | 50.0 | 58.2 | 50.1 | whole |
  | encoded words in a parameter in the parts | 49.3 | 134.5 | 50.5 | HeaderValues |
  | lines that look like boundaries | 50.0 | 949.4 | 0.4 | whole |
  | dashes | 50.0 | 27.6 | 0.4 | whole |

  The worst takes 117 MB. All lines are of 2026-12-23, with the charsets of several bytes. A message whose fields are hidden is copied for its parse, which is the 50 MB most of the lines above 49 MB show.

## Spec Change Log

- 2026-12-22, version of the parser: the frozen text pinned `mail-parser` `=1.0.4`. The orchestrator approved `=1.0.6`, there too, the first version with limits on headers, which replaces a scan of the source this story had written. No crate enters the graph.
- 2026-12-22, after the review: the pass that bounds the memory of the headers hides the fields that cost too much instead of lowering the limits of the parser on every header, and its count is checked against measured memory.
- 2026-12-22, after the review: a `cost` tier runs `cost.rs` every night, and a policy test requires that every tier of `scripts/check.sh` is documented and run by a workflow.
- 2026-12-22, after the second look: hiding a field leaves the lines of boundaries; three quadratic headers are bounded; an address has a domain; the fuzz crate takes `mail-parser`, at the version of the workspace, to compare the parts with.
- 2026-12-23, charsets of several bytes per character: the owner approved `encoding_rs`, which the frozen text excluded ("no dependency besides `mail-parser`"), through a feature of the parser. Three crates enter the graph: `encoding_rs`, and `core_detect` and `multiversion_no_op`, which it brings. A name, a subject and a preview in Shift_JIS, ISO-2022-JP, EUC-JP, GB2312, GBK, GB18030, Big5 or EUC-KR is the text it is, and so is one in IBM866, x-mac-cyrillic or x-user-defined, which the same feature reads.
- 2026-12-23, after the review of these charsets: the charset of a word, of a file name, of a boundary and of a `charset` is the one the parser takes, held to it by random comparison, and no other text is changed; a mark of UTF-16 changes no charset in a header either; encoded words in a row in a file name are one text.
- 2026-12-23, after the second look at them: an address header with bare carriage returns is read in one pass; `Part::file_names_differ` tells the names of one parameter that readers do not agree on; one percent sign that is no escape hides no other one.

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

### Charsets of several bytes per character, 2026-12-23

Three readers: one with the diff alone (B), one for the edge cases, who ran them (E), one for what no test holds (V).

| Finding | Decision |
| --- | --- |
| C1 (E1, E2, E8, B4, V5): the label is looked for at the start of the raw text, the parser takes it after a fold, a CR, an empty charset or a backslash. A boundary or a file name is lost and nothing says so | patch: one finder that takes the label the parser takes, for file names, boundaries, `charset` and ISO-2022-JP alike |
| C2 (B1, B3, E10, V8): text that names no charset is changed: the second section of a parameter, a plain name, a word that is no encoded word | patch: nothing but a label the parser uses is ever changed |
| C3 (E13, V1): a boundary that can be read is hidden for a label somewhere else in the field | patch |
| C4 (E3, B5): a mark of UTF-16 after a label of another charset hides `.exe` in a file name, or changes a boundary | patch for file names and boundaries; for a subject and a name of a person the same if it follows from the same code, otherwise it is said, since a word in UTF-16 can do as much |
| C5 (E5): a `charset` parameter written in a charset that is not decoded gives U+FFFD as the charset | patch, by C1 |
| C6 (E6): a file name in several encoded words has spaces nobody wrote, and loses a character cut between two of them | patch, for every charset: many clients write names so |
| C7 (E7): `cp932`, `cp950`, `iso-2022-jp-ms`, `-1`, `-2`, `cp50220`, `cp50221` are not known to the parser | patch, in headers and bodies |
| C8 (B2): the end of a long ISO-2022-JP name whose long section is not the first | patch |
| C9 (E9): a long name in UTF-16 is cut on an odd byte | patch |
| C10 (E12): a line of an ISO-2022-JP body that starts with the mark of UTF-8 | patch: that mark counts at the start of a body alone, where ASCII stays ASCII whatever it says |
| C11 (E4): the shapes for katakana of one byte end at their parenthesis, so they measure nothing | patch: quoted, in `growth.rs`, `cost.rs` and the table; the measured figures again |
| C12 (E11, B6): the comment on two words of ISO-2022-JP says the contrary of what is done and wanted | patch: the comment, the name of the test, a case for each |
| C13 (V2, V3, V4, V6, V7, V9, B7, B8): tests that do not hold what they name | patch, each |
| C14 (B9, B10, B11, B12, V): texts that say too much or too little: the ASCII a wrong byte may take, HZ and ISO-2022-KR shown as letters, the bound of the buffers, the three crates, 106 MB in `limits.rs` | patch |

Second look at the corrections, 2026-12-23. The earlier inputs hold, ordinary mail reads as before or better, and nothing new is more than linear. What it found, most of it older than the charsets:

| Finding | Decision |
| --- | --- |
| D1: an address header with bare CRs takes time that is quadratic in its length, in the parser (10 s for 260 kB). Port 25 refuses a bare CR, an importer does not | patch: linear for any bytes, with a shape in the `cost` tier |
| D2: sections whose numbers have a gap are joined, and nothing says that others stop there | patch: `file_names_differ` |
| D3: a name without quotes that holds a special character of RFC 2045 | patch: `file_names_differ` |
| D4: one percent sign that is not valid leaves every escape as written | patch: those that are valid are decoded |
| D5: a later section with a charset of its own | patch: read as text, as RFC 2231 has it, and `file_names_differ` |
| D6: `*+1` is taken for a number of section | patch: digits alone |
| D7: an encoded word in a name that does not decode is shown as written | patch: `file_names_differ` |
| D8: a NUL in a name, where some readers stop | patch: `file_names_differ` |
| D9: `filename*=evil.exe''; filename=ok.txt` shows `ok.txt` and tells nothing | patch: a charset that is not decoded here raises `file_names_differ`, also when the name it gives is blank |

## Design Notes

- **Consumers:** `delivery` (thread choice, stored metadata), `imap` (`BODYSTRUCTURE`, `ENVELOPE`, epic 3), `jmap`, `spam`, `search`. Expose data, not the types of `mail-parser`, so that a fork or a replacement stays inside this crate.
- **Working rules.** The orchestrator owns version control: no git write of any kind (add, commit, checkout, restore, stash) and no `rm`. Development runs on a Windows host: build and test only in Docker through `scripts/check.sh`, with `MSYS_NO_PATHCONV=1` in Git Bash and `TABELLARIUS_TARGET_VOLUME` set to the volume named in the brief, and do not edit a script while it runs. Files stay LF, without U+2014 or emoji. Nothing is deferred: finish it or report it.

## Verification

**Commands:**
- `sh scripts/check.sh` -- expected: exit 0
- `sh scripts/check.sh audit` -- expected: exit 0
