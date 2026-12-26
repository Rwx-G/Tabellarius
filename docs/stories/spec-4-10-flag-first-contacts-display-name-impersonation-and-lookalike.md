---
title: 'Story 4.10: Flag first contacts, display-name impersonation and lookalike domains'
type: 'feature'
created: '2026-12-25'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/docs/stories/spec-4-3-keep-known-correspondents-and-protect-their-mail.md'
  - '{project-root}/docs/stories/spec-4-7-score-message-content-links-hidden-text-image-heavy-and-bulk.md'
  - '{project-root}/.claude/rules/rust.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Clean, authenticated mail under the name of a colleague, or from a lookalike of a supplier's domain, has no point against it.

**Approach:** One account layer, `relationship`, compares the author of each copy with who wrote before, the books, the Users and the domains of the server. It gives points, and warnings the verdict keeps. The criteria of the epics apply, as read under Design Notes.

## Boundaries & Constraints

**Always:**
- **One account layer,** after all server layers. By its type it can never refuse.
- **Silent** for an author who is known or in a Hosted domain, and for a message without an `author`. One of those that is not proved is the matter of 4.2.
- **Seen** means: the account has a message of the same address (or registered domain) that is in a Mailbox other than Junk and Trash now. One that is in Trash alone may have come from Junk: it is not seen, and nobody is told that it is the first.
- **An author who is not aligned is never "seen".** Nor has it a first-contact sign: a signal of zero points says that nobody can tell.
- **The gate.** Name and lookalike signs are for an address that is not seen. An honest one is flagged once. An imitation is not silenced by it: only the User does that, who answers it or takes it out of Junk.
- **`message_authors`,** a derived table of `search` in each `account.db`: message id, registered domain and address, in one text. One row for a message with one `From` mailbox, gone with the message. Built in steps from `messages.details`, no blob is read. Until it is built, mixed scripts are the one sign.
- **`contact_index`,** a derived table of `pim`: for each contact, the key of its name and the key of each registered domain. Only entries that are Known now match.
- **The rule that decides a doubt.** No ordinary honest message reaches Junk by this layer and a missing proof of its author, by construction: all but the imitation is an ordinary sign, and has what the client, the files, the content and the learned words left of the one bound they share, 4.49 points (`MOST_OF_ALL` in `ordinary.rs`). So the layer goes in a round after the statistics. When signals were left out of the findings nobody knows what they were, and the doubts have no points. Words that may decide by themselves (story 4.11) count beside the bound, as they do beside the other ordinary signs.
- **Warnings** are a closed list in `Facts`, copied whole into the verdict record, never cut. The Webmail reads them (17.3, 18.3).
- **Nothing of what was matched** is in a signal, a log or a `Debug` form. The two domains that look alike are in the facts of the record, for the warning the reader sees; `explain` does not show the one that is known. A detail holds only what the message itself says: an Administrator reads `explain`, and must not learn the books of a User.
- **Users** are compared only within the Hosted domain of the recipient account.
- **Unicode data** is version 18.0.0, vendored and unmodified. A test fails when it differs from the version of the ICU data in the workspace.
- Every limit is in `types::limits`.

**Never:**
- Points below zero; a list of brands; a request to the network; a copy of the books in `spam`; a skeleton kept outside of a derived table; a real message in the repository.

## Points

Initial. Junk is at 6. The hints add up; of all the other signs the heaviest counts alone. All but the imitation are ordinary signs, within the shared 4.49 points.

| Signal | Points |
|---|---|
| Hints: first contact of the address / of its registered domain too, unless anybody gets an address there | 0.2 / 0.2 more |
| Doubts: name of a Known correspondent or of a User, name of the reader, an address in the name (in a Hosted domain, Known, or one that looks like these, not the author's), link to a domain that looks like a trusted one or has the whole of one in it, mixed scripts | 0.9 |
| Doubt: `From` domain close to a Hosted one | 0.5 |
| Doubt: the two signs of a `From` domain below, when the author is proved and the registered domain wrote before | 0.9 |
| Doubt: the whole of a trusted domain stands in the `From` domain before its ending (`example.org.evil.example`, `example.org.github.io`) | 2 |
| Doubt: `From` domain looks like a trusted one | 2 |
| **Imitation:** the name of somebody, from a domain that looks like that of the same person, under the three conditions below | 6.5 |

**The bound of the strong sign.** Two houses may have names that look the same letter by letter (`modem` and `modern`), and the User may have answered the lookalike before the real one ever wrote. So an imitation is one only when

1. the person it looks like is a User of the reader's Hosted domain, or a contact known for 90 days (`SPAM_CORRESPONDENT_ESTABLISHED_AFTER`);
2. the account keeps no mail of the other domain that is older than that: what comes later proves nothing, for anybody can send a harmless message first;
3. the User never took mail of the other domain out of Junk, which the verdict of a message that is kept tells.

Otherwise the message has a doubt, and its warning names both domains. What is left: a User who answered an imitator, whose real person writes for the first time more than 90 days later and never did before, finds that message in Junk, until one is taken out.

Two spellings of a word, `cæsar` and `caesar`, are close and never alike.

A doubt is worth its warning more than its points. An imitation goes to Junk alone. For a User the domain of the same person is that of the reader's Hosted domain; for a Known correspondent, a domain in their entry.

## Matching

**A name** is read as it is shown: what is written from right to left in that order, without controls and what shows nothing. It becomes a key: text in brackets taken out, unless no name is left without it, and so any address and any title; NFKD without accents; skeleton, lower case, skeleton again; `i` as `l`; words sorted, those written with one letter dropped. Two names match when their keys are equal. It counts with two words or more, or else three characters of Han, Kana or Hangul, and with no word of the short table of roles and parts of a house. A word of a script nobody takes for Latin (Hebrew, Devanagari, Thai and others) is compared by its letters, its vowel signs included. The first skeleton is for Cyrillic `М`, whose lower case looks like no `m`.

| Known: "Marie Martin" | Match |
|---|---|
| `MARTIN, Marie`; `Márie  Martin`; `Marie A. Martin`; `Marie Martin (Sales)` | yes |
| Cyrillic `Маrіе Маrtin`; `MARlE MARTlN`; a zero-width space inside a word | yes |
| `Marie`; `M. Martin`; `Marie Martin-Dupont`; `Marie Martin via List` | no |
| Known: `Support`, `Customer Service`, `Info Example` | never |

**A User** has no display name yet: the key comes from a local part of two words (`marie.martin`), each of two letters or more, without a digit. `human.resources` and `la.poste` are no persons by the table and by the article.

**A domain** is compared by its registered part, label by label, in its Unicode form: UTS #39 skeleton, then lower case, since `0` has the capital `O` as its prototype. A domain that is itself Hosted, or that of a Known correspondent, looks like nothing. Mixed scripts: a label outside *Highly Restrictive*, by the script extensions.

| `From` domain, `example.org` trusted | Result |
|---|---|
| Cyrillic `а`; `exarnple.org`; `examp1e.org` | looks like it |
| `exámple.org`; `exmaple.org`, `ex-ample.org` (Hosted) | close |
| `example.com`; `example-shop.org`; `mail.example.org` | nothing |
| `bücher.example`, `пример.example`, `日本abc.example` | nothing |
| `пpимep.example` (Latin `p`) | mixed scripts |

One edit is an insertion, a removal, a change or a swap of neighbours, in a label of 7 characters or more, not of a digit alone.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Honest stranger | aligned, nothing stored | 0.4, two warnings, Inbox | N/A |
| Same author again | first message kept / in Trash / in Junk | nothing / its doubts, no first contact / first contact | N/A |
| Forged address that is seen | not aligned | "cannot tell", 0 | N/A |
| Colleague from a private address | first time / later | 1.1 to 1.3, warned, Inbox / nothing | N/A |
| 5,000 junk messages of one address, none elsewhere | the next one | not seen; the search stops there | N/A |
| Several authors in `From` | any | each is looked at, the worst counts | N/A |
| Index not built | older account | a zero-point signal says so | built in the background |
| `account.db` cannot be read | any | not evaluated | counted |

</frozen-after-approval>

## Code Map

- `crates/spam/src/`: `layer.rs`, `findings.rs`, `facts.rs`, `record.rs`
- `crates/store/src/deliver_message.rs`; `derived_build.rs`
- `crates/delivery/src/pipeline.rs:840`, `crates/imap/src/connection/mail.rs:380` where a batch carries the search rows
- `crates/pim/src/family.rs`; `crates/delivery/src/outgoing.rs:134`
- Story 4.7: `content/names.rs` `registered`, `Facts::link_domains`, tier `corpus`
- `crates/tabellarius/src/spam.rs:23`; `crates/directory/src/snapshot.rs`

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- `lookalike`: skeleton, name key, domain key, mixed scripts; `build.rs` makes the table from `data/confusables.txt`; `AddressKey` and the registered domain move here from `pim` and `spam`; limits; fuzz target
- [x] `crates/search` -- `message_authors`, carried by the `carry` that is there, built in steps by the upkeep before the words, `author_history`; `crates/store` gives the `From` of an op
- [x] `crates/pim` -- `contact_index`, its carrier, `resembling`
- [x] `crates/spam` -- the layer, its table of points, the warnings in both records and their fixtures (format 1 in place)
- [x] `crates/tabellarius`, `crates/admin` -- the layer in service, with Hosted domains and Users from a closure over the directory snapshot; `explain` shows the warnings
- [x] `crates/spam/tests/relationship_corpus/`, tier `corpus`, nightly
- [x] replay generator, spine AD-4, `THIRD_PARTY.md`, `NOTICE`, threat model, `docs/testing.md`, `CHANGELOG.md`, epics 17.3, 17.8, 18.3

**Acceptance Criteria:**
- Given the tables of Matching and the matrix, then each row is a test; given that of the points, then every set of signs is tried: without the imitation none reaches Junk with an author in doubt, whatever share of the bound the others have
- Given the honest mail of the corpora, an account with 300 contacts whose names the authors bear, the five clients, files and none, no, few and enough learned examples, then none is in Junk with few examples or none
- Given the honest authors of `honest_tests.rs` and of the corpora, proved or not, with shares of the bound taken by ordinary signs and by learned words, and books of 0, 20, 500 and 20,000 people, then none is in Junk
- Given 500,000 messages of which 100,000 have one author, when a history is read, then the plan uses the index and no more than `SEARCH_AUTHOR_MESSAGES_READ_MAX` rows are read
- Given steps, a replay or batches, then `message_authors` has the same rows
- Given a message for 100 accounts, then each copy costs two reads of its `account.db`, and the throughput tier holds its rate
- Given a match, then no record, log or `explain` holds what the books or the directory have, searched for by marked words
- Given two offline builds, then the table has the same bytes
- Given port 25 and a User's name from another domain, then the message is in the Inbox and `explain` shows the warning; from a lookalike domain, it is in Junk

## Design Notes

**Why not the search index or a table of seen authors.** The full-text index mixes the address with the display name, which anybody writes. A count for each author would have to follow each move into and out of Junk. A row for each message follows only the ops that add or destroy one, as the search index does. Estimate, not measured: 25 MB for 500,000 messages, which are its bound. What is imported or appended is in it at once.

**What the gate gives up.** Somebody who sends a harmless message first is not flagged the second time, unless they imitate somebody. The first one was, and the usual fraud waits for an answer, which makes its author known anyway. An honest author whom nothing proves is never seen, so is flagged each time. Without the gate, what a platform sends under the names of friends would be flagged for ever, and nobody would read the warning.

**Spam delivered before** counts as seen when it reached the Inbox and nobody moved it to Junk.

**Lookalikes out of scope.** Another ending (`example.com`) and a longer name are mostly honest. One edit is compared with the Hosted domains alone, few and in memory: the books would need an index of variants, and who imitates a supplier takes their name too. A Cyrillic word whose letters all look Latin (`сахар`) is honest unless it looks like a trusted domain.

**Unicode.** `confusables.txt` (763 KB, SHA-256 `6ed3ee96...e18f5b92`, 6,712 rows) becomes a sorted table of less than 64 KB. Its license, Unicode-3.0, is allowed already; the text goes beside the file, with a row in `THIRD_PARTY.md` and a line in `NOTICE`. Scripts and default-ignorable characters come from `icu_properties` 2.4.0, which `idna` already compiles in, on Unicode 18.0.0: a new edge, no new crate. Labels are compared one by one, so right-to-left text is not reordered. Skeletons change between versions, so the builder of `contact_index` follows the version of Unicode, and with that of `message_authors` the version of the lists of shared endings.

**Bounds.** For a copy: 5,000 rows for the address, as many for the domain, and one lookup for the name, the `From` domain, each of 32 link domains and each of 128 names in them at most. The reads stop at the first message that is kept, so a flood in Junk has to be larger than that to hide what an author wrote. `contact_index` has two rows for a contact of one address.

**The corpus of SM-10.** Synthetic: impersonation, lookalikes, and phishing in a clumsy and a polished wording. Each file names its world (contacts, Users, Hosted domains, history), its proof and the signals expected. Honest twins stand beside them (homonym, private address, list, platform, internationalized domain), and known misses, such as a stolen mailbox. The PR tier holds each file to its signals, and no honest one in Junk. The nightly run prints, for each kind, the share in Junk, flagged only, and missed, and whether the wording changed a verdict. A number, not a floor: a target would measure our choice of messages.

**Criteria read otherwise than written:**
- *A local User's display name.* None exists before story 17.8. The local part stands for it; 17.8 adds the names of Identities.
- *The name matches.* Only while the address is not seen. 18.3 shows the stored warning, and computes none.
- *Skeleton equal.* On the registered domain, in lower case, with the additions above. Two honest domains can share one (`modem`, `modern`): hence a doubt.

**What the build changed.**
- *`message_authors` is in `search`, not in `store`.* Every batch that adds or destroys a message carries the rows of `search` already, and its upkeep builds in steps in the background. In `store` both would have been written a second time. `spam` may depend on `search` for it (AD-2). The author is there as text: two addresses with one digest would have let one pass for the other.
- *The points.* The spec gave 3 to a name. With the 3.5 points an honest answer may have for its content and no proof, a colleague at a private address was in Junk. The corpus of 4.7 showed it.
- *The world of the corpus* is one for all the files: one reader, one contact, one other User.
- *The domain signs are doubts.* The spec gave 3 and 4 points to a domain alone, outside of the shared bound. An honest one with 0.5 to 2 points more was in Junk.

## Verification

**Commands:**
- `sh scripts/check.sh pr`, `corpus`, `fuzz`, `throughput`, `latency`, `memory`, `kills` -- expected: exit 0
- `sh tests/e2e/run.sh` -- expected: exit 0
