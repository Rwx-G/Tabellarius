---
title: 'Story 4.7: Score message content: links, hidden text, image-heavy and bulk mail'
type: 'feature'
created: '2026-12-25'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/docs/stories/spec-4-1-score-every-message-and-decide-inbox-junk-or-refusal.md'
  - '{project-root}/.claude/rules/rust.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Nothing reads what a message says.
**Approach:** `mime` tells the links and pictures of a page beside its texts, in one walk. `spam` reads each message once into a `Content` that every layer shares, and the server layer `content` scores it and asks the domain lists. The criteria of story 4.7 in the epics apply, as read under Design Notes.

## Boundaries & Constraints

**Always:**
- **Read once.** `Mail::content(&Compute)` gives an `Arc<Content>`: the first layer that asks has it made, the others wait for it. It holds the shown text (cut), counts, links and pictures, never the tree. Its text goes in no log, `Debug` form, fact or record.
- **Bounds,** in `types::limits`: HTML bytes read for one message, all parts together (1 MiB), shown text kept, links, addresses unwrapped, depth of unwrapping (5). What `Content` keeps is borrowed for as long as the message is judged.
- **Time.** The new walk of `mime` takes a closure that says whether to go on, called every few thousand steps, so `Budget::step` stops it.
- **Memory** is borrowed by the size of the texts, on the thread that reads them, and never waited for. When there is less, their start is read, by halves down to 16 KiB; then nothing, and the next layer that asks tries again.
- **Never clean without a trace.** A part that is not read (limit, budget of the bodies, memory) gives the signal `content-not-read`, with the cause, and a token. It has points when the author chose the size, none when the server lacked memory. A list that gave no answer or was not asked is told in a signal without points.
- **Links** come from `<a>` and `<area>`, and from the text of plain parts. A host is the one a browser goes to, as `mime` gives it. A link that `mime` refuses (`javascript:`, `data:`) is told with its kind.
- **Unwrapping** parses and never fetches. Known redirectors are a table (host, path, parameter, encoding); their end is where the link goes. An address in a parameter of any other link is only one more name to ask about.
- **Names asked,** in one call: ends and hosts of deceptive links, then of the links the reader sees most (letters shown, area of the picture in it), then of the others, then of remote pictures. Names under one registered domain count once among the first. Links nobody sees come last.
- **Shown name.** A link names a domain when its text has `http(s)://` or `www.`, or is as a whole a host name whose ending is not one of files. An address of mail is none.
- **Two names are related** when one is below the other or both have the same registered domain, by the last two labels, or three after a shared ending such as `co.uk`, from a short table.
- **Hidden** means surely hidden on a screen in light colours: not displayed, not visible, tiny, transparent, no room, out of the page, or a contrast close to none. Over an image it is unknown. What a media query may show is *conditional*, and so are the `Hidings`.
- **Honest hidden text** has no points: a preheader (before any shown text, within a limit), less than 50 characters in all, and text whose words are also shown, as in a page with a version for phones.
- **Points** are constants in one table of the crate, each signal in one group, each group with a cap. The whole layer has a cap of 12, below the refusal threshold: content alone never refuses. A cap shows as a signal below zero.
- **Facts** are tokens of a closed vocabulary, with counts in steps, and the domains of the links in the order they are asked. No path, no parameter, no word of the message.
- **Round:** after authentication, whose `AuthorProof` it reads.

**Never:**
- A request to a link or a picture; a decoded picture; a list of words; a new dependency; points for a punycode name (4.10) or an attached file (4.8); a hash of a picture (4.9); points below zero but for a cap; a real message in the repository.

## Points

Initial, tuned on the corpora. Junk is at 6, refusal at 15.

| Group (cap) | Signal | Points |
|---|---|---|
| Listed (6.5) | the worst domain is on one list / on two or more | 4 / 6.5 |
| Links (5) | text names the author's domain, link goes elsewhere, author *not aligned* | 3 |
| | text names another domain than the target | 2.5 |
| | the same through a click counter (Design Notes) | 0 |
| | public IP address as host; name before an `@`; host in disguise | 3; 3; 2.5 |
| | `data:` or `vbscript:` link; `javascript:` that does something | 3; 1 |
| | shortener; unusual port; deeper than the unwrapping; domains left out | 1; 0.5; 1.5; 1 |
| Hidden (5) | 50 characters or more; 400 or more, or more than is shown | 3.5; 5 |
| | the same, conditional | half |
| | long plain text that the page does not say | 1.5 |
| Shape (3) | one large picture; many pictures; more picture bytes than text; remote pictures alone | 1.5; 1.5; 1.5; 1 |
| Bulk (2) | no `List-Unsubscribe`: bulk headers, or a shape of 2.5 with a link in the picture | 2 |
| | the same with platform marks alone | 0.5 |
| Unread (1) | a limit left something out | 1 |

- **Shape** needs less than 200 characters shown and a picture that is large (or whose size nobody knows, for "remote alone"). Without a link in a picture it is capped at 1: a person who sends a photo looks the same.
- **What reaches Junk:** two lists; one list with any strong sign; hidden text with a deceptive link; a full shape without unsubscribe (4.5 to 5) with one sign of another kind. Shape and bulk alone stop at 5.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Newsletter, own name shown, click counter of its platform | aligned, or proof undetermined | 0 | N/A |
| Same text, `From` forged | not aligned | 3 | N/A |
| Phishing, one link, shows a bank | attacker's own aligned domain | 2.5 | N/A |
| `https://evil.example/?u=https://bank.example` | text shows the bank | mismatch, both names asked | N/A |
| Preheader of 120 letters with fillers | newsletter | 0, token | N/A |
| Block for phones, shown by `@media` | words also shown | 0 | N/A |
| `font-size:0` on cells, text sized again inside | layout | 0 | N/A |
| White on white, with a dark mode rule | 500 characters | 2.5 | N/A |
| Code or receipt, logo, platform marks | no unsubscribe | 0.5 at most | N/A |
| Photo of a friend, "look" | large JPEG, no link | 1 at most | N/A |
| 60 domains, a bad one last | visible links | the most seen asked, "left out" fires | N/A |
| 3 MB of HTML, the links at the end | author's choice | `content-not-read`, start judged | N/A |

</frozen-after-approval>

## Code Map

- `crates/mime/src/html/style.rs:1211` `texts`: the walk to extend; `urls.rs:109` `read`; `mod.rs:182`
- `crates/mime/src/bodies.rs`, `header_texts.rs`
- `crates/spam/src/mail.rs`; `compute.rs:374` `borrow`; `facts.rs`; `author.rs`; `reputation.rs:576` `ask`
- `crates/delivery/src/turns.rs:103` the lender
- `crates/tabellarius/src/spam.rs:23` `server_layers`

## Tasks & Acceptance

**Execution:**
- [x] A. `crates/types` -- limits, with their assertions against the time of a layer and the memory lent
- [x] A. `crates/mime` -- `Html::outline(go_on)`: texts with the link they are in, links (address, or kind when refused, in disguise or not), pictures (kind of address, stated size, link, style); `text_parts`; fuzz target `html` covers it; cost tier has it
- [x] A. `crates/spam/src/content/` -- `Mail::content`: reading, links, hidden text, pictures; fuzz target `message_content` with seeds; cost case
- [x] B. `crates/spam` -- the layer: unwrapping, names, shape, points; fuzz target `links` (unwrapping) with seeds
- [x] `crates/tabellarius` -- the layer in service, after authentication
- [x] `crates/spam/tests/corpus/` -- synthetic messages by kind, honest and not, with a `README.md`; test in the PR tier
- [x] `crates/spam/examples/score_mail.rs`, `scripts/score-mail.sh` -- the owner's measure
- [x] `scripts/check.sh corpus`, nightly; throughput tier with the layer
- [x] `docs/testing.md`, threat model, `docs/operations`, epics 4.8 to 4.11 (what `Content` gives), `CHANGELOG.md`

**Acceptance Criteria:**
- Given the table of points, then no signal reaches the refusal threshold, no group but "listed" reaches Junk, and the layer never passes its cap, tested over the table and on random contents
- Given the synthetic corpus, then every honest message is below Junk, at 4 points at most unless its file says why, and every hostile one has the signals its file names; the shares are printed
- Given several layers that ask for the content of one message, then the page is parsed once
- Given the worst pages of the cost tier in many parts, then the layer ends in its time, the next message is judged meanwhile, and what is borrowed covers what is measured
- Given a message with links, then the fixture nameserver sees each name once, and nothing of a path or a parameter
- Given less memory than the texts need, then their start is read; given none, then the message is judged on its headers; both with the trace, and without a wait
- Given messages with marked words, addresses and file names, unreadable or not, when the owner's script ends, even by a panic, then its output has none of the marks
- Given port 25 and a message of the owner's kind (one linked remote picture, junk hidden text, no unsubscribe), then it is in Junk and `explain` says why

## Design Notes

**Click counters.** A newsletter shows `shop.example` and links to the counter of its platform, as phishing does. What differs is whose name is shown. The author's own, when the proof does not deny it, has no points. When it does, that is the forged sender, with the most. A third party's name has none only if all hold: the proof does not deny the author, `List-Unsubscribe` is valid, and one host takes at least 5 links and half of all. It gives up the spammer who does all of that from their own domain, for the lists, 4.10 and 4.11.

**Order of the names.** Any order can be learned. By visibility, a decoy goes first only where the reader sees it.

**Unsubscribe.** The header counts when it holds a `mailto:` or `https:` address. It never earns points, for anybody can write it. `Auto-Submitted: auto-generated` takes a message out of "bulk headers".

**Between lanes.**
- *4.14:* `PictureHeader::read` on a prefix of attached, `cid:` and `data:` pictures. Its fuzz target meets that criterion.
- *4.9:* it tells the pictures it did not look at, and `Content` tells which parts the page shows and how large. `data:` pictures are counted here, by number and bytes in steps; nobody hashes them.
- *4.8:* the shown text for the fuzzy hash. Files are not in `Content`: 4.8 reads each by pieces, 4.9 its start; a copy would hold up to 37 MB. *4.10:* the names shown and the domains of links.
- *4.11:* the shown text, without the hidden one, and the tokens.

**The owner's script.** `score-mail.sh SPAM_DIR HAM_DIR`, each a Maildir or a tree of files, mounted read-only in a container without network. It prints, for each side: the number of messages, the share by steps of the score, the share at Junk and at refusal, the share with each signal, the share not read by cause. A failure is a count. The lists are not asked and authentication is undetermined, and it says so: real scores are higher for spam.

**Criteria read otherwise than written:**
- Corrected in the epics, with reasons.
- *Corpus.* Synthetic in the repository, as the owner decided. The baseline of SM-3 comes from the script and from Shadow mode.

## Notes of step B

- **Where it is.** `crates/spam/src/content/`: `signs.rs` (the table of points and the caps), `weigh.rs` (what is found), `headers.rs`, `names.rs`, `redirects.rs`, `layer.rs`. `MessageContent::found_offline` is the same without a service, for the corpus and the script of the owner.
- **The start of a message** is an honest preheader only where 50 characters show after it, or where there is a way to leave the list. A picture with a few hidden words below it has a start and nothing after it.
- **The time of the lookups.** `Reputation::ask_until` ends with what came by then. A layer now knows the end of the evaluation (`Compute::until`), so that a dead DNS costs neither its own signs nor the message.
- **A forger while the DNS is out.** Where the domain of the author publishes no policy, nothing aligns and the proof is denied: the forger has the 3 points. The proof is undetermined only while the DNS does not answer about what could prove the author, or a Trusted relay names no client. A newsletter looks the same then, so there are no points, and the signal `link-counts-clicks` tells of it.
- **Shares on the corpus,** by this layer alone: 4 of 16 messages of spam in a picture are in Junk, and none of 18 honest ones. The usual advertisement, a linked picture without a way to leave, has 4.5 to 5. The four have hidden words, a poisoned plain text or a link to an address as their second sign.
- **Other points, measured and left.** 1.5 more for a linked picture with less than 50 characters beside it and no way to leave, with a cap of 4 on the shape, puts 11 of the 16 in Junk instead of 4, and 2 of the 18 honest ones instead of none: the poster of a small shop, and a one-line answer above a banner with a link. Honest mail in Junk is not worth that. The table stays as approved: the lists, the hashes (4.8, 4.9) and the learned words (4.11) are there for the rest.

## After the review

The rule that decides a doubt: no honest message reaches Junk from this layer and a missing proof of its author together. It is held by a bound, not by a list of cases (the first point). What changed of the table and of the matrix above, which stay as they were approved:

- **The bound.** All signs but those of the reputation services have 4 points at most together, unless one of them is a deceit, which honest mail does not do by accident (`DECEITS` in `signs.rs`). 4, for a missing proof with an SPF that only doubts has 1.5 and Junk begins at 6. A shown name that leads elsewhere is not among them: honest newsletters do it with their own name and with those of others. More signs never give fewer points.
- **With the client (story 4.5).** Each layer kept its bound and both together did not: of the 70 honest messages, 41 were in Junk from a client without a reverse name that nothing proves, and 26 from one with a good name, for thirty recipients. What honest clients have (no reverse name, one that does not lead back, the name of a line, many recipients: 3.5 at most) now counts in the same 4 points, so the content has what is left of them. The points of the client stay as they were. None of the 70 is in Junk from any of these clients. Since story 4.8 the ordinary files of a message count in the same bound, which is in `ordinary.rs`.
- **One entry of one list** gives its points once, though the author, the sender and the links are of its domain: the layer of the links gives only what it has beyond those of the client's layer. Both together had 7 of one entry.
- **A mailbox for a site.** `http://name@shop.example/` in a message of `shop.example` is `link-with-a-user-of-the-author`: the same 3 points, but no deceit. Only one plain word before the `@` and the own domain of the author behind it make it one, since either alone is what a forger writes.
- **Shape and Bulk** have one cap of 3 together: a small shop does both. A linked picture alone does not make a message bulk. `bulk-without-unsubscribe` has 1.5 points. A picture is large from 150,000 pixels, all of them together, so the banner of a signature is not. A remote picture without a size is the mark of a firm unless the message says nothing in letters.
- **Hidden.** The start of a page goes on after one line of 80 characters at most, "View in your browser" for instance. The 200 letters are free once for the start and the quoted message together, and once in what `itemscope` marks for programs; only what is beyond them counts. Hidden much is 400 letters, or more than 200 that are more than what shows. What is folded away in a `<details>` below a summary that shows is not hidden. A colour that is not worked out (`oklch()`, `var()`) leaves a doubt; the colours of the system are those of a light screen. Letters that a style may hide have half the points and count for no text that shows. `content-behind-filler` (3.5) is a message past the limit that shows less than 200 characters, but for one whose room the file of a picture took.
- **Quoted.** What follows a header its reader sees, below some text of the sender's own: three lines in a row of the shape "name: value" with an `@` in one, four without, one below a line such as "Forwarded message", or a line such as "On Monday, Shop wrote:", as the common mail programs write these in their languages. A `<blockquote>` or a class alone makes no quote. What is hidden there has the points it has anywhere. A link there that shows a name and leads elsewhere has 0.5, unless it is the name of an author who is not proved.
- **Reading.** Comments are left out before a page is parsed, those of style sheets too, scripts have 16 KiB, and style sheets half of the room of a longer page. From a `<template>`, a `<select>` or an SVG on nothing is left out. The page is read the same but for these: the check of `crates/mime/tests/support/markup.rs` holds it, on the corpus and in the fuzz target `html`.
- **Redirectors.** Each address in the parameters of each one passed is told and asked about. Where it has two addresses to choose from, with a scheme or without, a shown name has to go with both, and the record names the one it does not go with. The names shown over one host count once when one of them is the author's. Its own name, shown over an address that leads elsewhere, deceives, unless the text is that whole address.
- **Names.** Alone, a name is a site with `www.`, a scheme, a path or an ending of a short list. It gives up `bank.net` alone, for `ASP.NET` and `main.go` are written so. A name below what a country gives to anybody (`bank.com.br`) is a site, and one that starts as a file does (`messages.fr`) is none. The services are asked about the registered domain, for what stands before it may be made for one reader; the later layers still have the whole hosts.
- **Figures on the corpus**, by this layer alone and then with the most points of a missing proof: 1 and 2 of 17 messages of spam in a picture are in Junk, 1 and 2 of the 11 others, none of 70 honest ones in either. The bound costs what was in Junk by many small signs: a picture with little hidden text, or beside a plain text of other words. The lists and the learning are there for these.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh cost`, `fuzz`, `corpus`, `throughput`, `memory` -- expected: exit 0
- `sh tests/e2e/run.sh` -- expected: exit 0, the message of the owner's kind in Junk
