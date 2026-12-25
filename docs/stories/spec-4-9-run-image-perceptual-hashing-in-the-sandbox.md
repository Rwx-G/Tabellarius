---
title: 'Story 4.9: Run image perceptual hashing in the sandbox'
type: 'feature'
created: '2026-12-24'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/.claude/rules/rust.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Image spam is recognized by its pictures, and no process may decode them: a flaw of a decoder in the server would reach the keys and the stores.

**Approach:** The crate `sandbox` starts `tabellarius sandbox --role image`, a confined child that decodes pictures and answers with perceptual hashes. Pass A builds all of it below `spam`. Pass B, once 4.1 is merged, gives the hashes to the score.

## Boundaries & Constraints

**Always:**
- **Life of a child.** One child for each message, started on demand, gone after its last answer. None is idle: the pool is a number of places (`SANDBOX_CHILDREN_MAX`). No child sees the pictures of two messages. When one dies, another takes the pictures that are left, within the same deadline.
- **Start.** The program is `/proc/self/exe`, which still leads to the running version after a package upgrade. Empty environment, working directory `/`, standard output and error on `/dev/null`. The socketpair is the standard input, so no `unsafe` and no `pre_exec` is needed.
- **Confinement, by the child, before it reads a byte.** In this order: refuse to go on with more than one thread or with a descriptor past the standard three; `NO_NEW_PRIVS`; no core file; `RLIMIT_CPU`; `RLIMIT_AS` at what the process maps already plus `SANDBOX_CHILD_ANON_BYTES`; the filter. A step that fails ends the child with a status of its own.
- **Filter.** A list of allowed calls, by name, each found by measure. Any other call kills the process, never an `errno`. `mmap` is allowed only for private anonymous memory that is not executable. `read` and `write` only on the socket.
- **Frames.** A length, then the body. The answer has one fixed form with the version of the hash. The parent refuses a longer length before it reserves memory for it, and ends the child on any other form.
- **Time.** The caller gives a deadline, which covers the wait for a place, the start and every picture. At the deadline the caller has its answer and the child is killed.
- **Answer, for each picture:** a hash, `plain` (too small or too uniform to tell apart), or `unknown` with its cause. Every `unknown` is counted by cause. No picture, hash or size in a log.
- **End.** Each child belongs to a task that kills and reaps it, also when its caller goes away. The stop of the server kills children at once and waits for none to finish.
- **Hash.** 256 bits, integer arithmetic only: first frame, transparent parts over white, luma, average over 64 x 64 cells, DCT, the 16 x 16 lowest frequencies without the constant ones, each compared with their median. The version changes with the algorithm, and hashes of two versions never match.
- Every size, count and time is in `types::limits`.

**Never:**
- Decoding in the server process; a hash as a reason to refuse a message; a thread in the child; a dependency beside `image` and `seccompiler`; EXIF rotation, animation past the first frame, mirrored or heavily cropped copies.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Same picture | encoded again, resized, slightly changed | distance within the threshold | N/A |
| Tracking pixel, single color | 1 x 1, blank banner | `plain` | N/A |
| Bomb | dimensions or memory past the limit | `unknown` | refused by its header, or the child dies |
| Truncated, not a picture | cut PNG, text named `.png` | `unknown` | the same child goes on |
| Decoder crashes | panic, abort, stack overflow | `unknown` for that picture, hashes for the others | new child |
| Decoder hangs | endless loop | `unknown` at the deadline | killed |
| Forbidden call | `open`, `socket` after init | `unknown` | killed by `SIGSYS` |
| Hostile child | garbage, a length too long, half a frame, silence | `unknown` | killed |
| No place before the deadline | another message has it | `unknown`, no child started | N/A |
| Child cannot confine itself | the host refuses a step | `unknown`, nothing decoded | one error in the log, until it works again |
| Server killed | child at work | the child ends by itself: end of file, or `RLIMIT_CPU` | N/A |

</frozen-after-approval>

## Code Map

- `crates/types/src/limits.rs:612` the two sandbox constants, `:2484` the sum of NFR-2, `:2733` the idle line
- `crates/tabellarius/src/lib.rs:102` `run`, `command_line.rs:25` `Command`: a hidden subcommand, handled before any runtime or log exists
- `crates/tabellarius/src/supervisor.rs:228` `background`, `:550` `drain`; `metrics.rs:176`
- `dist/tabellarius.service:145` `SystemCallFilter`; `dist_tests.rs`
- `tests/e2e/host/check.sh`: the shipped unit under systemd 252
- `crates/tabellarius/src/process_tests/imap/memory.rs`: the NFR-1 gate, which counts children

## Tasks & Acceptance

**Execution, pass A (done):**
- [x] `Cargo.toml`, `layers.toml`, `deny.toml` -- the crate; `image` and `seccompiler` allowed for `tabellarius-sandbox` alone; overflow checks
- [x] `crates/sandbox` -- frames, child, filter, limits, hash, places, counts
- [x] `crates/tabellarius` -- `sandbox --role image`; the check at the start of the server; metrics; the stop
- [x] `dist/tabellarius.service` -- `SystemCallFilter=seccomp`, held by `dist_tests.rs`
- [x] `crates/types` -- limits, idle line, sum of NFR-2
- [x] `fuzz` -- `sandbox_picture` (decoders and hash, in the process of the fuzzer), `sandbox_answer` (the frames the parent reads), with seeds
- [x] tests -- the matrix, with a test program whose decoders misbehave on purpose; no such decoder is in the shipped binary
- [x] measures -- calls used by each format, memory and time by size, cost of a start, matches and false matches
- [x] spine AD-19, `docs/testing.md`, `docs/security/threat-model.md`, `docs/operations`, `CHANGELOG.md`

**Execution, pass B (done):**
- [x] `crates/spam` -- choose the pictures of a message by the header check of `mime`, call the sandbox within the time of the layer, put the hashes in the features; `unknown` is "not evaluated" and never a signal
- [x] the memory a child has beyond its own line is taken from that of the deliveries, without waiting; none left is `unknown`
- [x] a test through port 25: a picture that hangs the decoder, and the answer to `DATA` within the budget
- [x] for 4.11: `Facts` has the hash whole and in its version, which gives its bands; the tokens of a hash are its bands, not the hash (Design Notes)

**Acceptance Criteria:**
- Given the running server, when a child is at work, then `/proc/<pid>/fd` has the standard three alone, its environment is empty, and it has one thread
- Given the shipped unit under systemd 252, when the server starts, then a child confines itself and answers
- Given a binary replaced under a running server, when a message has a picture, then the child is the version of the server
- Given a thousand children that end in every way of the matrix, or whose callers leave, then no zombie, descriptor or place is left
- Given a stop with a child at work, then the drain takes no longer than without it
- Given the idle server, then it has no child, and the NFR-1 gate passes with that
- Given 2,000 different generated pictures (textures, gradients, shapes, layouts of text), then at most 1 pair in 100,000 is within the threshold
- Given copies of them, as JPEG of quality 50 and up, at half and at one and a half times the size, or with noise, another brightness or a changed line, then at least 95 percent are within it
- Given a picture of 2 megapixels in each format, progressive JPEG included, then it is hashed within the memory limit

## Implementation Notes

Measured before the approval, on a development machine (x86_64, release binary of 33 MB):

- A start and exit of the binary (`--version`) takes 1.0 ms at the median and 1.6 ms at the 99th percentile, for 0.3 ms with `/bin/true`. At 10 messages a second, each with pictures, that is about 1 percent of one core. The confinement comes on top and is measured in pass A.
- A process of the binary that waits has 0.8 MB of anonymous memory but maps 100 MB. An absolute `RLIMIT_AS` would mean nothing, so the limit counts from what is mapped. A second thread would reserve an arena of 64 MB or more: one more reason for a single one.
- After the file of the binary was replaced, `/proc/<pid>/exe` read as `... (deleted)` and still ran the old version. `current_exe` would give a path that does not exist.
- Systemd 252 (Debian 12) has the call `seccomp` in none of the sets the unit allows; 257 has it in `@default`. Under the unit as it is, the child would be killed on Debian 12 as it installs its filter. `setrlimit` is refused by `~@resources` on both; `rustix` uses `prlimit64`, which `@default` has.
- The unit refuses `capset` (`@privileged`), so the child cannot give up `CAP_NET_BIND_SERVICE`. Its filter leaves it no call that would use it.

Measured in pass A: see "Sandbox" in `docs/testing.md` (calls, memory, time, matches) and "Pictures in messages" in the threat model (starvation). Bands of 16 bits it is: 3,167 of 2.27 million pairs of different pictures share one, and nearly every copy does.

## Spec Change Log

- 2026-12-24, approval: the pictures of one message have `SANDBOX_MESSAGE_TIME_MAX` (500 ms) together and are at most `IMAGES_PER_MESSAGE_MAX` (8), so ten messages of the slowest kind have to wait before one is starved in a layer of 5 s.
- 2026-12-24, approval: the child ends with the server by the parent death signal too. Its race is closed by the end of file. The kernel ties it to the thread that started the child: should that thread end first, the picture is `unknown`.
- 2026-12-24: a child is not dumpable, which holds more than a core limit of zero, and says it is confined before it is sent a picture.
- 2026-12-24: textures of the hash tests have as much detail in each octave as photographs. Smoother ones were mostly `plain` and tested little.
- 2026-12-25, review: a hash has two looks of 256 bits, at the whole picture and at what is within its uniform borders, and two hashes are as far apart as their closest looks. Trimming alone was measured first and is worse than none: a line changed at an edge, or an encoder's noise, moves the border, and 151 of 269 copies were known in place of 276 of 280. The version stays 1, since no hash was ever stored.
- 2026-12-25, review: a picture that is its own mirror image or half turn is hashed by other frequencies, in the place of those its symmetry leaves at zero.
- 2026-12-25, review: `plain` is told from `faint`, and a start that the time cuts (`slow start`) from a picture that is late. The metric `sandbox_pictures` counts every picture by its answer.
- 2026-12-25, review: the child also refuses an output that is not `/dev/null`, sets `RLIMIT_DATA`, and makes itself the first process to end without memory.
- 2026-12-25, pass B: the check of the first bytes did not exist in `mime`, so it is written here, with a fuzz target (since story 4.14 it is `PictureHeader`, one reader for both); story 4.7 and the image proxy (FR-84) have it to use.
- 2026-12-25, pass B: the sandbox asks for the memory of a child once the message has its place, and no longer before. A message that waits would otherwise hold the share of a child it has not, and the third one to wait would find none. An answer `no memory` is counted like the others.
- 2026-12-25, pass B: the largest pictures of a message are looked at, not the first ones, which icons and decoys could fill.
- 2026-12-25, pass B: `Facts` counts the pictures without a hash by kind, each cause of an `unknown` apart, and tells a picture that says it is small from one that is large and `plain`. A layer that knows nothing of any picture is evaluated all the same: only then are its facts kept.
- 2026-12-25, pass B: the field is added to the first format of the findings and not to a second one, as story 4.3 did: no released server ever wrote it.
- 2026-12-25, pass B: the files of one message are bounded together too (`IMAGE_FILES_MAX_BYTES`), so that one message cannot take the memory others are judged with.
- 2026-12-25, pass B: the fuzzer found an animated WebP on which a debug assertion of `image-webp` fails. The server is built without it, and there the product wraps and a pixel gets another color. The fuzz targets let that assertion pass, and no other.
- 2026-12-25, review of pass B: a file that is no picture takes no place, and a picture ranks by no more pixels than its file is long enough for. The bound of tries, 32, and the 64 pixels for each byte are initial values.
- 2026-12-25, review of pass B: a large message waits for the sandbox for 100 ms at most, and is then `busy`. Few large messages waiting at once was the other way: it leaves those that wait their memory, for as long. A text of 11 MB behind 40 slow messages took 19 s before, 12 s with a wait of 500 ms, 6 s with 100 ms and as much with none.
- 2026-12-25, review of pass B: `Facts` has `not_looked_at`, the causes for which a message may have pictures nobody looked at, and a kind `not_read` for the formats no child decodes. Texts are looked at too. As before, the first format of the findings is changed in place, since no released server wrote it.
- 2026-12-25, review of pass B: PDF files, office documents and archives are not told of here. They are known by their type, for story 4.8.

## Review Triage Log

Review of 2026-12-25, independent, with probes and mutants. It found no way out of the confinement.

| Finding | What | Verdict | Severity | What was done |
| --- | --- | --- | --- | --- |
| M1 | a child cut during its start outlives its place, `held` and `finish()` | patch | medium | the message owns it from the spawn on; a child slow to start is tested at the deadline, when its caller leaves and at a stop |
| M2 | the filter tests pass with more calls allowed, or fewer conditions | patch | medium | the compiled filter is interpreted in a unit test, for every number, architecture and argument case; the misbehaving children keep what they open |
| M3 | a picture beside its mirror image or half turn is `plain` | patch | medium | other frequencies in the place of the empty ones; `faint` apart from `plain`; threat model |
| M4 | a border or a crop leaves few bands in common | patch | medium | a second look within the borders; the changes are a table with a test; what 4.11 must do is in the Design Notes |
| L1 | a child can reuse what the program maps | patch | low | `RLIMIT_DATA` |
| L2 | the service ends with a child that has no memory | patch | low | `OOMPolicy=continue`, and `oom_score_adj` raised by the child; both tried under the shipped unit |
| L3 | the reasons of a failed start | patch | low | `/proc` has a reason of its own; a slow start is counted as such, and logged when the child had the whole time of a message; the check at the start is tried up to `SANDBOX_CHECK_TRIES` times |
| L4 | outputs 1 and 2 are taken on trust | patch | low | the child checks them |
| Mutants | those that survived | patch | low | each has a test. `NO_NEW_PRIVS` left out stays unseen, since `seccompiler` sets it as well, and so does the hook of a panic, whose message the filter stops too |
| Found on the way | the memory of the decoded picture was not counted, so a picture too large died at the limit in place of an answer | patch | low | it is reserved before the decoder runs: `too large`, and the child goes on |
| Found on the way | the host run compared messages by a number the reader may give itself, and took a service just killed for one started again | patch | low | it compares their content, and reads the process first |

Review of pass B, 2026-12-25, independent, with probes and mutants. Nothing high.

| Finding | What | Verdict | Severity | What was done |
| --- | --- | --- | --- | --- |
| M1 | files of a few bytes take every place, and the picture is not hashed | patch | medium | they take none, up to a bound of tries, and rank by their length; tests with such files before and beyond that bound |
| M2 | large mail waits behind slow pictures | patch | medium | a large message waits a short time for its place; `picture_flood.rs` holds it |
| M3 | pictures that leave no trace | patch | medium | every part is looked at whatever its type; `not_read` and `not_looked_at`; criteria of story 4.7 for `data:` addresses |
| L1 | files that fit are too many by the ends of their lines | patch | low | those are not counted |
| L2 | a GIF of 1x1 with a larger frame passes for small | patch | low | its sides are those of its first frame too, and the child is given a screen that holds it |
| L3 | an animation is hashed by its first frame, and nothing says so | patch | low | `LaterFrames` among the causes; threat model |
| L4 | the exception of the fuzzer lets a whole file pass | patch | low | its words are compared too |
| Mutants | those that survived | patch | low | each has a test |
| Found on the way | a GIF with a long comment before its frame would be decoded by its screen | patch | low | the screen is corrected on the whole file |

## Design Notes

**No idle child.** `RLIMIT_CPU` counts over the whole life of a process, so a child that is kept would die sooner or later of honest work. One that was taken over by a picture would answer for the mail of others. Neither is worth 1 ms.

**Memory.** The budget has 8 MiB for one child, which does not hold a picture of 2 megapixels with its file. The sum of NFR-2 has 0.07 MiB left, and the idle budget 0.23 MiB. So: 32 MiB for a child, 8 of them its own line, the other 24 from the memory of the deliveries for as long as it runs, as a text search does. The idle line becomes zero with its reason, and the 8 MiB move to the sum of NFR-2, which then counts the idle budget by its lines and no longer by the ceiling. One place stays enough: at 10 messages a second it leaves 100 ms for each.

**Filter by names.** `seccompiler` takes numbers, which only `libc` has, a dependency nobody approved, or names, with its feature `json` (`serde`, `serde_json`, both in the tree). Names it is; they also resolve for each architecture. NFR-30 has x86_64 alone for now: the filter is built for aarch64 in a test, but the calls are measured on x86_64 only, and the first aarch64 build has to measure them again.

**The check at the start.** The server checks the sandbox once, in the background after it is ready, on a picture of its own, and logs an error when it does not work. That check stays: it is what tells an Operator that a host refuses the confinement.

**Bands.** Story 4.11 counts tokens, which match exactly, while two copies of a picture differ by some bits. A hash as one token would almost never recur. Cut into bands, two hashes that differ in fewer bits than there are bands share at least one. Pass A measures bands of 16 and 32 bits on the generated pictures and gives the crate a function for the better one; 4.11 uses it.

**What 4.11 has to do with the bands.** Cap the weight of all the bands of one picture together, at that of one token: they are one sign, seen up to twice sixteen times. Never let them decide alone, nor carry a message over a threshold without a sign of another kind: whoever sends spam with a common logo teaches its bands, and mail that has the logo by right would pay for it. For the same reason a band seen in both spam and wanted mail says nothing. Pages of one template share bands though they are different pictures (`pages_of_one_template_share_bands`). `plain`, `faint` and `unknown` have no band and no weight.

**What the hash cannot do.** Two pictures with the same layout and another text may match, and a sender who changes the layout each time is not caught. It is one feature among others.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh fuzz`, `memory`, `burst` -- expected: exit 0
- `sh tests/e2e/run.sh host` -- expected: exit 0, with a child that answered under the shipped unit
