# Hostile and ordinary markup

The files of `attacks/` and `mail/` are written for this project: none is a
message anybody got, nor copied from another corpus. `crates/mime/tests/markup.rs`
cleans each of them, the fuzz target `html` starts from them, and story 4.14
opens the same ones in a browser. It also checks that the first table names each
file of `attacks/`, and that no advisory is in both tables.

## Attacks

The last column has the advisories whose technique the file holds: those of
`ammonia` in the RustSec database, or in its changelog where a version stands,
and those of DOMPurify on GitHub, as they were on 2026-12-24.

| File | Technique | Advisories |
| --- | --- | --- |
| `annotation-xml.html` | An annotation that holds HTML only while its encoding is there | RUSTSEC-2026-0193 |
| `attribute-breakout.html` | A value that would close its attribute if a quote were not escaped |  |
| `clobbering.html` | Names that hide a property of the page from its own scripts | GHSA-p3vf-v8qc-cwcr |
| `comments.html` | Comments that end where a reader does not expect it |  |
| `css-at-rules.html` | Rules that load, name or lay out something elsewhere |  |
| `css-end-of-sheet.html` | The end of the style element in a string, a comment or an address |  |
| `css-escape-container.html` | Selectors and blocks that would reach the page around the message |  |
| `css-functions.html` | Functions that name an address, nested and in odd spellings | RUSTSEC-2026-0373, ammonia 4.2.6 |
| `css-leaks.html` | Selectors that tell the sender what the page says |  |
| `css-out-of-place.html` | Properties that put a text over the page around the message |  |
| `css-quotes.html` | A quote or a parenthesis in an address, which would end it | RUSTSEC-2021-0157 |
| `css-schemes.html` | Schemes that run, in a style |  |
| `custom-elements.html` | Unknown names, those of components and of Office among them | GHSA-v9jr-rg53-9pgp |
| `event-attributes.html` | Handlers of events, behind every separator the parser takes |  |
| `foreign-in-integration.html` | SVG in an integration point of MathML, and MathML in one of SVG | RUSTSEC-2026-0533, RUSTSEC-2025-0071 |
| `form-feed.html` | A form feed ends an attribute without quotes | RUSTSEC-2022-0003 |
| `forms-nested.html` | A form in a form, which the parser drops when it reads the page again | GHSA-63q7-h895-m982, GHSA-vhxf-7vqr-mrjg |
| `hidden-schemes.html` | Schemes that run, hidden by entities, spaces and control characters |  |
| `hosts-in-disguise.html` | Addresses a careless reader takes for others |  |
| `links-opener.html` | A link that gets hold of the page it was opened from | GHSA-8hgg-xxm5-3873 |
| `nesting.html` | Elements so deep that a browser flattens them | RUSTSEC-2019-0001, GHSA-gx9m-whjm-85jf, GHSA-mmhx-hmjr-r674 |
| `other-addresses.html` | Addresses in attributes other than href and src | ammonia 4.2.6 |
| `polyglot.html` | One line for many contexts |  |
| `raw-text-elements.html` | Elements whose content is text to one reader and markup to another | GHSA-r47g-fvhr-h676 |
| `raw-text-values.html` | End tags of raw text in values, for a page that is put in such an element | GHSA-h8r8-wccr-v5f2, GHSA-v2wj-7wpq-c8vv, GHSA-v8jm-5vwx-cfxm |
| `script-elements.html` | Elements that run or load something, in odd spellings |  |
| `selected-content.html` | An option that a browser copies into another element | GHSA-87xg-pxx2-7hvx |
| `style-mutation.html` | MathML and a style sheet whose end moves when the page is read again | RUSTSEC-2021-0074, RUSTSEC-2025-0071, GHSA-mjjq-c88q-qhr6 |
| `svg-active.html` | What else runs or loads in SVG and MathML |  |
| `svg-animation.html` | An animation that sets an address after the page was checked | RUSTSEC-2021-0158, RUSTSEC-2026-0213, RUSTSEC-2026-0716, GHSA-c6gr-qvv4-5v3f |
| `svg-ends-early.html` | A tag that closes the SVG, with a sheet after it | GHSA-chqj-j4fh-rw7m |
| `table-out-of-place.html` | Content the parser moves out of a table, which then reads otherwise | ammonia 4.2.6 |
| `templates.html` | Markup kept in a template, where a walk of the page does not look | GHSA-x4vx-rjvf-j5p4, GHSA-rp9w-3fw7-7cwq |

## Advisories that cannot apply

| Advisories | Why |
| --- | --- |
| GHSA-hrxw-jjj6-2g2j, GHSA-qm7q-q8h9-jg8q, GHSA-94h2-9755-qfgp, GHSA-cg2g-xh64-v4q7, GHSA-gvmj-g25r-r7wr, GHSA-crv5-9vww-q3g8 | A mode that takes template expressions such as `{{x}}` out of the text. Nothing here evaluates a text, and there is no such mode. |
| GHSA-mrv2-3pqr-j5jr, GHSA-p98j-92pf-mc4p, GHSA-55q2-fjhq-7xh7, GHSA-6688-9rhm-gjv2, GHSA-hpcv-96wg-7vj8, GHSA-4w3q-35jp-p934 | The cleaning in place of a live page: its shadow roots, its frames, nodes a script changes meanwhile. The crate reads a text and writes another one. |
| GHSA-c2j3-45gr-mqc4, GHSA-jxrp-r7gx-q4j8 | Properties a script added to the prototype of every object. The lists here are constants. |
| GHSA-cmwh-pvxp-8882, GHSA-vxr8-fq34-vvx9, GHSA-76mc-f452-cxcm, GHSA-39q2-94rc-95cp, GHSA-h7mw-gpvr-xq4m, GHSA-9p3w-6h5p-cv75, GHSA-cjmm-f4jc-qw8r, GHSA-cj63-jhhr-wcxv | Options and hooks of the caller that weaken the lists. The cleaning has no option: a caller answers with an address, and nothing else. |

## Mail

| File | What it has of ordinary mail |
| --- | --- |
| `newsletter.html` | Tables in tables, `bgcolor` and `width`, inline styles, a sheet with `@media` and `:hover`, conditional comments of Outlook, a hidden preheader, an image that counts who opens it |
| `outlook.html` | A reply written in Outlook: `MsoNormal`, elements of Office, a `cid:` image, a quoted message |
| `reply.html` | A reply of a webmail: quotes in quotes, a signature, lists, code |
