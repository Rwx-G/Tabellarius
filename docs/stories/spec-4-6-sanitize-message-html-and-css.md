---
title: 'Story 4.6: Sanitize message HTML and CSS'
type: 'feature'
created: '2026-12-24'
status: 'done'
route: 'dispatch'
review_loop_iteration: 1
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Message HTML can run script, track and exfiltrate. Nothing cleans it.

**Approach:** `mime` parses HTML once with `html5ever` into a tree of its own. From that tree it writes clean HTML, every URL through one trait of the caller, and gives each text its effective style for story 4.7. The CSS tokenizer is ours. Every criterion of story 4.6 in `docs/prd/epics.md` applies, but for the departures below.

**Departures from the epic, decided by the owner on 2026-12-24:**
- `html5ever` alone, instead of `ammonia` and `lol_html` (Design Notes).
- `srcset`, `image-set()`, `cross-fade()` and the other rare URL constructs are removed, not rewritten.

## Boundaries & Constraints

**Always:**
- **Parse.** A whole document, scripting off. `<body>` becomes the container and keeps its colours, classes and style.
- **Elements.** Each element of the tree is in one of three sets: kept; unwrapped (its content stays: unknown and Office elements, `<form>`, `<button>`, `<noscript>`); removed with its content (scripts, SVG, MathML, frames, embedded objects, media, `<template>`, `<title>`, the other form controls). An element that is not of the HTML namespace is always removed with its content. An unlisted one is unwrapped.
- **Never written:** a comment, a doctype, a foreign element, an element whose content the browser reads as raw text, except one `<style>`, ours. So no text we write can change how the browser reads the rest.
- **Attributes** are allow-listed for each element. The writer escapes `&`, `<`, `>`, `"` and the no-break space, and quotes every value.
- **Stable output.** The output is parsed again and must give the tree it was written from. If not, the new tree goes through the same filter and is written in turn, 3 passes at most; then only the text is kept, escaped. The rewriter is asked in the first pass alone.
- **URLs.** One function reads a URL as a browser does: entities and CSS escapes decoded, control characters and spaces around it dropped, tabs and line breaks inside it too. It gives a kind by scheme, from an allow list for each use (link, image, image of a style). `//host` is `https`. Any other relative URL is dropped, since a message has no base. The rewriter gets the use and the URL, and answers with the URL to write or nothing. Its answer is escaped like any other text.
- **Links** get `rel="noopener noreferrer"` and `target="_blank"`, whatever the message says.
- **`BlockRemote`,** the MVP-A rewriter, keeps links, blocks every image, `cid:` and `data:` included, and counts them by kind. Story 4.14 signs `cid:`.
- **CSS declarations.** A property is kept if it is on the allow list and every function in its value is too. One unknown function drops the declaration. Out by absence from the lists: `position`, `content`, `behavior`, custom properties, `var()`, `attr()`, `env()`, `expression()`.
- **CSS rules.** Style rules and `@media` alone, with media features from a list. Every other at-rule and every nested rule is dropped with its block. `@media` is kept because newsletters need it on a phone.
- **CSS output** is written from decoded tokens, never copied: no comment, no `<`, every block and string closed. A `</style>` in a string cannot come out.
- **Selectors.** Types, classes, ids, `*`, the four combinators, simple pseudo-classes from a list, and attribute selectors on `class` and `id` alone. A selector with anything else is dropped, the others of its list stay. Each one left is prefixed by the container and a descendant combinator. `html`, `body` and `:root` at its start stand for the container.
- **Effective style.** For each text: font size in pixels, colour, background, `display`, `visibility`, `opacity`, by the cascade (importance, specificity, order, inheritance, HTML attributes such as `bgcolor`). It comes from the tree before the filter. A value that depends on a media query or cannot be worked out is told as unknown, never guessed.
- **Cost.** Limits in `types::limits`: bytes of HTML and of CSS, nodes, open elements, attributes of one tag and of all, CSS nesting, rules, selectors, parts of a selector, steps of the cascade. Nothing recurses on the input. What is past a limit is left out, the text kept where it can be, and the result says that it is cut.
- No text, URL or name of the message in a log or a `Debug` form.

**Never:**
- Network, clock, randomness, global state set by us; a second path for URLs; a cleaning by search and replace.
- The Content origin, its CSP, the image proxy, the spam signals, a change to the text of the search or of the preview.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Mutation | `<math><mtext><table><mglyph><style><!--</style><img title="--&gt;&lt;img src onerror=..&gt;">` | no foreign element, no raw text, same tree when read again | N/A |
| Hidden scheme | `jav&#x09;ascript:`, `\6a avascript:` in CSS | dropped, the rewriter is not asked | N/A |
| End tag in a string | `a{font-family:"</style><script>"}` | nothing of it outside of a string of our `<style>` | N/A |
| Selector that leaves | `:is(html) p`, `a, :not(x)`, `+ p`, `} p` | dropped; `a` stays, scoped | N/A |
| Unclosed | `@media screen{p{color:red` | rule kept and closed, as a browser does | N/A |
| URL without quotes | `url(//h/a\)b)` | asked as `https://h/a)b`, use: image of a style | N/A |
| Outlook | `<!--[if mso]>..<![endif]-->`, `<![if !mso]>x<![endif]>` | nothing; `x` | N/A |
| Newsletter | nested tables, `bgcolor`, `width`, inline styles, `@media` | all kept | N/A |
| Hidden text | class with `font-size:0` in a sheet, on a parent | each text below it: 0 px | N/A |
| Too deep, too many | a million `<div>`, rules or attributes | text or a cut result, within the bound | result says cut |

</frozen-after-approval>

## Code Map

- `crates/mime/src/bodies.rs:169` `Bodies::decoded` gives bytes; `charset.rs:120` `body` makes the text, private: a caller needs a public way to the text of a part
- `crates/mime/src/shown.rs:126` `text_of` uses `html_to_text` of `mail-parser`: left as it is
- `crates/mime/tests/cost.rs`, `scripts/check.sh cost`: the pattern for a bound in time and memory
- `fuzz/fuzz_targets/mime_message.rs`: properties shared with the tests, counting allocator
- `html5ever` 0.40.1: `tokenizer/mod.rs:540` compares each attribute with all before it; `tree_builder/mod.rs:963` and `:1084` go through the open and formatting elements; `:269` `trace_handles` tells how many there are
- `deny.toml`: MPL-2.0 is refused

## Tasks & Acceptance

**Execution:**
- [x] spine Stack table, AD-15 or AD-16 where they name the parser; `Cargo.toml` -- `html5ever`, exact pin; `ammonia` and `lol_html` leave the table
- [x] `crates/types` -- the limits, each with its reason
- [x] `crates/mime/src/html/` -- parse within limits, tree, element and attribute lists, URL reading, writer, passes
- [x] `crates/mime/src/css/` -- tokenizer, rules, selectors, values, writer, cascade
- [x] `crates/mime` -- public: the text of a part, the parsed page, its cleaning, its texts with their style, the rewriting trait, `BlockRemote`
- [x] corpus in `crates/mime/tests/markup/` -- one file for each payload, with the technique it shows; written for this project, so no row in `THIRD_PARTY.md`; story 4.14 reads the same files
- [x] fuzz targets `html` and `css` with seeds
- [x] `check.sh cost` -- the worst shapes known for HTML and CSS
- [x] `docs/testing.md`, `docs/security/threat-model.md`

**Acceptance Criteria:**
- Given any payload of the corpus, or any input of the fuzz targets, when it is cleaned, then a parse of the output finds only listed elements and attributes, and the output parsed again gives the same tree
- Given a rewriter that answers with a marked URL, when any payload is cleaned, then every URL of the output has a mark that was given out; the check reads the output with `html5ever` and the CSS tokenizer, and walks every attribute and value, not a list of known ones
- Given a selector of the output, when it is matched on a page that holds the container among other elements, then it matches none outside of it
- Given the value of a CSS token, when it is written and read again, then it is the same token
- Given the largest input within the limits in the worst shapes known, when it is parsed, cleaned and its styles worked out, then each takes 1 s at most in `check.sh cost`, on a release build, and memory stays under a bound of `types::limits`; twice the input takes about twice the time
- Given the ordinary newsletters of the fixtures, when they are cleaned, then their layout attributes, colours, widths and `@media` rules are those of the source
- Given the shipped binary, when its dependencies are read, then nothing links the `log` crate to our logs, since the debug lines of `html5ever` quote the message

## Spec Change Log

2026-12-24, asked for at the approval:
- The corpus follows the advisories of `ammonia` and DOMPurify: its `README.md` has the payload of each, or why it cannot apply. The threat model says that the filter is ours, and what holds it.
- An `<img>` whose only address is in `srcset` is counted (`ImagesLeftOut::unread`), with those whose address is relative or not allowed.
- Each text says how many characters it shows and how many come before it, for the preheader of a newsletter. Nothing is judged.

2026-12-24, while implementing:
- The blocked images are counted in the result, for any caller, not in `BlockRemote`.
- An effective value is the one without the rules that may apply, and whether they could change it (`Shown`), rather than "unknown": story 4.7 needs both.
- The page is always read by the rules of a page with a doctype. Story 4.14 has to serve it with `<!DOCTYPE html>`.
- A link whose rewritten address starts with `#` gets no `target`, or it would open a new window on the same page.
- There is no limit on the nesting of CSS: nothing recurses there, and its bytes are bounded.
- Reading and cleaning take a time in line with the size. Finding the styles takes that of the rules times the elements, up to `CSS_MATCH_STEPS_MAX`; past it every style is told as uncertain.
- A page is written again up to 3 times, and no more once `HTML_PASSES_MAX_BYTES` were written.
- The corpus is beside `tests/fixtures/`, not in it: the tests and the seeds of `mime_message` take every file there for a message.

2026-12-25, after the review:
- **Two elements, not one, are around the message.** The outer `<div>` has `contain:paint;overflow:auto` and is out of the reach of every rule of the message. The `<main>` in it has the class, the id, the language, the direction and the styles of `html` and of the body, and `html`, `body` and `:root` in a selector stand for it.
- What it gives up: `html` and `body` are one element. A size that is a share of the size around, given to both, counts once, and a rule that tells one from the other by an attribute selector for the exact class may miss.
- Every id and name starts with `tabellarius-`: in attributes, in selectors, in the links to them, and in an answer of the caller that is a place of the page.
- `rem` is written in pixels when a style sizes `html`, or it would be a share of the page around.
- Image maps are kept, their links through the rewriter. The content of `<video>` and `<audio>` is kept, since it is what a reader without them sees. So are `role`, for a list of roles that only describe a text, and the `aria-` attributes that name one.
- `:nth-child()` and its like are kept, and `:not()` when it holds nothing but simple selectors.
- The addresses asked of the caller for one page and the bytes of its answers are bounded (`HTML_ADDRESSES_MAX`), and so are the tokens of one value (`CSS_TOKENS_MAX`). Past them the result is cut.
- The caller gets the host a browser goes to, in the form the DNS holds. An address without a valid host is dropped.
- The effective style knows more: what the rules left out may make of a value (`otherwise`), the room an element leaves to its text, how far a text is out of its place, the height of its lines, what Outlook hides, and a set of other ways to hide a text (`Hidings`), told and not worked out. Rules in rules, animations and the sheets of SVG and of `data:` links count there.
- It is the style before the reader does anything: `:hover` and `:focus` match nothing.
- A text turned around with `direction` and `unicode-bidi` stays as the message has it, in the page and in the texts: real mail in Hebrew or Arabic needs both.

## Review Triage Log

Loop 1 (2026-12-25): one reviewer, with Firefox and 200 mutants of the code.

| Finding | Decision |
| --- | --- |
| H1: finding the styles took 10 to 16 s on one page of 2 MB | patch: a letter is lowercased once, a rule keeps the strongest value of each property, each step is charged for the bytes it reads; the three shapes are in the cost tier |
| H2a: a declaration a browser refuses won the cascade | patch: each value is read whole by the grammar of its property, `css/says.rs`; compared with Firefox |
| H2b: rules in rules, animations, sheets of SVG and of `data:` links were not seen | patch |
| H2c: a sheet in a template, or of a type with spaces, was applied | patch |
| M1: sizes that are no number or have no end | patch: every number is bounded before it is multiplied |
| M2: easy ways to an uncertain style | patch: what the rules left out would say is told beside; `:not()`, `*\|p` and `:nth-child()` are worked out |
| M3: ways to hide a text that were not told | patch: the first group is worked out, the second is told as a hint |
| M4, M5: a message drew over the page around it, and the rules on the class of the body were lost | patch: two elements |
| M6: more memory than the bound | patch: two more limits |
| M7: ids and names came out as written | patch: a prefix, which the check of every page looks for |
| Low ones: `width="600px;"`, maps, fallback content, `role`, `min()`, logical sides, ranges in media features, `* p`, `rem`, hosts, the doc of `clean` | patch |
| Low: a cleaning came close to its bound of a second | patch: `&` and `"` are written by number, which is read in half the time |
| 105 mutants that no test killed | patch: a list of what must never be written, by reason, checked on what comes out, and a test for each behavior |
| Found while comparing with Firefox: `all: unset` was not seen in the effective style | patch |
| Found while fixing: a value of a `style` attribute too long to be read was not told by `texts()` | patch |

## Design Notes

**Why neither `ammonia` nor `lol_html`** (read on 2026-12-24: `ammonia` 4.2.7, `lol_html` 3.0.3, `html5ever` 0.40.1):
- **License.** Both need `cssparser`, and `lol_html` also `selectors`, with no feature to leave them out. Both are MPL-2.0, which `deny.toml` refuses.
- **CSS.** `ammonia` cleans `style` attributes, not sheets: it panics when both `<style>` and its style filter are on. The sheets would need a second parser, `lol_html`, that may read the page otherwise.
- **Tree.** `ammonia` gives its tree only under an unstable flag, and story 4.7 needs one. It would be a second parse with other rules.
- **Limits.** `ammonia` has none on nodes, depth or attributes, and no place to put one before the parser. What costs is quadratic in `html5ever`, under it.
- **What it gives up.** The allow lists and the fixes of `ammonia`: 11 RustSec advisories to date. Its mutation cases need SVG, MathML or raw-text elements that its user allowed, and we never write one. The corpus covers their techniques.
- `html5ever` is under MIT or Apache-2.0, and under `ammonia` anyway, so the graph gets smaller.

**Bounding `html5ever`.** Three measures, each before the cost is paid:
1. A linear scan counts the attributes of any tag that could start at each `<`, by following the few states of a tag for all of them at once. Comments and raw text cannot mislead it; it may only count too many.
2. A filter sits between the tokenizer and the tree builder. Every few tags it asks `trace_handles` how many elements are open or wait to be opened again. Past the limit it passes on end tags and text, no start tag. The limit is under the depth of about 512 at which browsers flatten a page.
3. The tree counts nodes and attributes. Past the limit, nothing more is passed on.

**Same tree, for a browser.** This story checks it with `html5ever`; story 4.14 has the real browser. The safety does not rest on it: with no raw text and no foreign element in the output, a browser cuts it into the same tags whatever tree it makes of them.

**For story 4.14 and the image proxy.** A sender can have an image of a style loaded by a media query or `:hover`. It tells the size of the window and its orientation, the density of the screen, whether the reader prefers dark colours or less motion, whether the page is printed, and each element the mouse or the focus comes to. The rewriter knows the use, so it can refuse these alone. The selectors on `href` or `src` are out for a like reason: they could read a signed URL a character at a time.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh fuzz`, `cost` -- expected: exit 0
