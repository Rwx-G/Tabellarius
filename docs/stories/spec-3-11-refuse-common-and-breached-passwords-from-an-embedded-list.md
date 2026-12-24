---
title: 'Story 3.11: Refuse common and breached passwords from an embedded list'
type: 'feature'
created: '2026-12-23'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-3-context.md'
  - '{project-root}/.claude/rules/rust.md'
  - '{project-root}/.claude/rules/derived-not-transcribed.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Story 3.1 checks only the length of a new password, so a breached one, or the account's own address, is accepted.

**Approach:** A maintainer script derives the 1,000,000 most prevalent hashes of Pwned Passwords into a vendored 8 MB file. `auth` refuses a chosen password that is listed or contains a word tied to the account. The criteria of story 3.11 in `docs/prd/epics.md` apply, as completed below.

## Boundaries & Constraints

**Always:**
- **Source.** The range API, SHA-1 mode, all 1,048,576 prefixes; no other dump. Generic User-Agent, 16 connections at most, back-off on 429 and 5xx. Each decompressed body is checked against its `Content-MD5`.
- **Selection.** Highest count first, ties by lowest hash, no duplicate prefix.
- **Resume.** Ranges are folded in order into a bounded heap; heap and next prefix are saved atomically at intervals. The corpus is never written to disk.
- **File.** `crates/auth/data/breached-passwords.bin`: 8-byte big-endian prefixes, strictly ascending, no header. Nothing incomplete or out of bounds is written.
- **Record.** Version and digest live only in the `THIRD_PARTY.md` row, which the script prints. The corpus has no version number: the row gives the first and last day of the download.
- **Embedding.** `include_bytes!` in a static with 8-byte alignment, read in place as `[u8; 8]` entries whose byte order is their numeric order. No `unsafe`, no `build.rs`, no heap.
- **Check.** On the NFKC form, before the hash permit is taken: length, account words, list. Every unmet rule is reported with its reason code, for the UX checklist.
- **Words.** Address, local part of at least 4 code points (owner, 2026-12-23), Hosted domain (ASCII and Unicode forms) and product name, compared after NFKC and lowercasing.
- **SHA-1** comes from aws-lc-rs through `crypto`, named for this use only. The digest is wiped and never logged.

**Never:**
- A download by CI, a build or a test; a placeholder list in a merged tree.
- The rules at sign-in; fuzzy matching.
- A new dependency, in Rust or Python.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Listed | 15 or more code points, in the list | refused, link still valid | breached reason |
| One character away | neighbour of a listed one | accepted | N/A |
| Account word | domain in another case inside | refused | account word reason |
| Several rules | short and listed | both reasons | N/A |
| Sign-in | listed password set earlier | accepted | N/A |
| Script killed | restarted | same bytes as an unbroken run | N/A |
| Damaged range | wrong `Content-MD5` | asked again | stops after bounded retries, state kept |

</frozen-after-approval>

## Code Map

- `crates/types/src/limits.rs:1687` the budget line exists, at zero bytes; the entry and file bounds do not
- `crates/tabellarius/tests/supply_chain.rs:1753` `check_embedded_data`: digest and license only
- `crates/crypto/tests/kat/kat.py` precedent for plain Python; the CI image has 3.11
- `scripts/check.sh` `pr_tier`, and the `release` tier, which checks no binary size yet
- `tests/e2e/compose.yaml:89` a server without any network

## Tasks & Acceptance

**Execution:**

Phase A, before crate `auth`:
- [x] `scripts/vendor_password_list.py` -- the script; its header states the coverage limit and the cost
- [x] `scripts/tests/test_vendor_password_list.py`, `scripts/check.sh` -- `unittest` against a local stub server with a small synthetic corpus: ties, resume, damage, back-off, refusal to write; run by the PR tier
- [x] `tests/fixtures/password-list/` -- list built from that corpus; the Python test rebuilds and compares it, the Rust tests read it
- [x] `crates/types/src/limits.rs` -- entry and byte bounds
- [x] `crates/crypto` -- SHA-1 function with known answers
- [x] `.gitattributes`, `_typos.toml` -- data file and fixture are binary

Phase B, on crate `auth`, without the real file:
- [x] `crates/auth` -- list type over borrowed bytes, lookup, word rule, set of reasons; every caller that sets a password passes through it; tests on the fixture per principal type

Phase C, with the file the owner produced:
- [x] `crates/auth/data/`, `THIRD_PARTY.md` -- file and row, in one commit
- [x] `crates/auth` -- embed it; size and multiple of 8 asserted at compile time, order and count by a test
- [x] `scripts/check.sh` -- the release tier refuses a binary of 80 MB or more
- [x] e2e -- the server without network refuses a listed password of 15 or more characters
- [x] `CONTRIBUTING.md`, `CHANGELOG.md` -- refresh once per minor release; the new rules

**Acceptance Criteria:**
- Given a build without network, when the binary is read, then the list is in a read-only section with the digest of the row

## Implementation Notes

Phase A (2026-12-23):
- The three bounds shared by the script and `types::limits` are literals on both sides, compared by the Python test. A compile-time assertion ties the file size to the other two in Rust.
- Every entry is one integer (count above the complement of the prefix) in the heap and in the save. A count over 32 bits stops the run.
- A reply cut short or not matching its `Content-MD5` is asked again. One that matches and does not parse, one out of bounds, a redirect or a 4xx other than 429 stops the run at once. A 429 or 5xx holds back every connection, and a `Retry-After` over 300 seconds stops the run.
- SIGTERM and SIGINT save and end the run between two ranges, with exit code 1. The save is written before the requests under way are waited for.
- A request that fails is made again up to 11 times, over about 18 minutes in all, so a shorter outage of the network is waited out. A longer one stops the run, which goes on from its save when started again.
- A periodic save that fails is reported and tried again at the next one. A failure of the last save, of the save on a stop or of the list ends the run with exit code 1 and its reason.
- The output directory must exist: the script does not create `crates/auth`, since a directory of `crates/` without a manifest breaks the workspace. `--output` and `--state` name other places.
- The PR tier runs the Python tests in a container without a network. What the script expects of a reply rested on the measures of the Design Notes until the real run of 2026-12-23: 1,048,576 ranges, no failed request, 32 minutes.
- Measured with a full heap of 1,000,000 entries: 1.4 ms of processor time a range without TLS, 12 MB a save, written in 0.2 s.

Phase B (2026-12-23):
- `Auth::activate` is the one call that sets a password. `Hashing::hash` takes a `Chosen`, which only `Password::chosen` makes, so a later caller cannot go around the rules.
- The words are those of the account of the link, so the link is looked up before the hash, and again after it as before. A link that does not work costs a hash all the same, and the word of the address is then not among the reasons.
- The address is not a word of its own: whatever contains it contains its domain.
- The words and the password are compared after decomposition, lowercase, uppercase, lowercase and composition, without the dot of an `i`. Lowercase alone tells the two small sigmas apart, and a letter may have its capital in one form only. A test types a word with each letter of Unicode in each case. The copy of the password this needs is wiped.
- After the hash, the link must lead to the account and the address it led to before: an account resumed or renamed meanwhile was not checked for its words, so its link is refused, and works when tried again.
- `types::limits` has no bound on the heap of a lookup, contrary to the epic: a lookup allocates nothing by construction, being a binary search in borrowed bytes for a hash held on the stack.
- A text over `PASSWORD_TEXT_MAX_BYTES` is not read, so it is told to be too long and nothing else.
- The codes of the reasons are the member `rules` of the problem document; the texts are its detail, which the CLI prints. The catalog of texts comes with epic 11.

Phase C (2026-12-24):
- `BreachedPasswords::EMBEDDED` is the list. A missing file, or one of a wrong size, is a build error; a test reads the order and the count of 1,000,000. `Auth::new` always takes a list, which lets the tests give the fixture.
- `scripts/check_release_binary.py`, run by the release tier, checks the size of the binary and finds each file of the `Embedded data` table in it: once, with the digest of its row, in a section that is loaded and not writable.
- Release binary on 2026-12-24: 31,553,576 bytes. `RssAnon` of a server without mail was 4,184 kB before the first lookup and after 201 of them, while the pages of the binary's read-only data went from 2,012 to 9,500 kB in `RssFile`. So the list adds nothing to the memory budget, which counts `RssAnon`, and the kernel can drop its pages.
- The start reads none of the list: its order is checked by a test, not by the server.

## Spec Change Log

## Review Triage Log

Independent review of phases A and B, 2026-12-23. Phase C was read apart, with the real list.

| # | Finding | Verdict | What is done |
|---|---|---|---|
| 1 | A link that starts to work during the hash sets a password whose words were not looked for | patch | Both looks at the link must lead to the same account and address |
| 2 | Greek and Turkish letters have forms that lowercase alone does not bring together | patch | Compared after both cases, without the dot of an `i` |
| 3 | A `Chosen` could be made outside of the rules | patch | `Password::chosen` alone makes one |
| 4 | A bound on the memory of a lookup that takes none | patch | Removed, with the reason in the notes |

## Design Notes

Cost of one refresh. The download is extrapolated from three ranges measured on 2026-12-23 (about 45 KB gzipped, 85 KB raw, 2,160 hashes each); the duration is that of the real run:

| Requests | Download | Disk | Memory | Duration |
|---|---|---|---|---|
| 1,048,576 | about 48 GB (89 GB raw) | under 30 MB | under 150 MB | 32 minutes |

Order is checked by a test: a constant evaluation over a million entries trips the `long_running_const_eval` lint. The SBOM is first generated by story 13.4, which takes this list from its `THIRD_PARTY.md` row.

## Verification

**Commands:**
- `sh scripts/check.sh pr`, `release`, `startup` -- expected: exit 0
- `sh tests/e2e/run.sh smoke` -- expected: exit 0
