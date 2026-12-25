---
title: 'Story 4.11: Classify with per-account statistics and a server-wide supplement'
type: 'feature'
created: '2026-12-25'
status: 'in-progress'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/docs/stories/spec-4-7-score-message-content-links-hidden-text-image-heavy-and-bulk.md'
  - '{project-root}/.claude/rules/rust.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** The filter does not learn: spam the User has corrected ten times scores the same the eleventh.

**Approach:** The account layer `statistics` compares the tokens of a message with those of the account's examples of spam and of wanted mail. What an account lacks is filled from an average over the other accounts. The criteria of story 4.11 in the epics apply, as read under Design Notes.

## Boundaries & Constraints

**Always:**
- **Tokens,** made once for each message. The layer keeps those of the last four in memory, by a keyed hash of the message: each copy of a message for several accounts is read anew, with a `Mail` of its own.
  - *Words* of the subject and of the shown text, never the hidden one: lowercase, without invisible characters, 2 to 32 characters. A longer word gives its length in steps, a run of digits its number of digits. Each word alone, and with each of the two after it, with the gap (OSB, window of 3). Scripts without spaces: each pair of neighbouring characters stands for a word.
  - *Author:* address, domain and display name, each made with whether the proof is denied. A forged friend is thus not the friend, and imported mail, which nobody can check, speaks for the mail that comes.
  - *Headers,* from a closed list: `Reply-To` domain when it differs, `List-Id`, mail program, character set. Never `Received`, `To`, a date, an id, nor a header another filter wrote.
  - *Links and structure:* the `Facts` of the message.
  - *Pictures:* the whole hash.
- **At most 1,000 tokens** a message. Those of the author, headers, links and structure always have a place. At most 200 are of links, 100 of structure, 16 of the header. Of the words, 500 come from the start, the others are those with the lowest hash: nobody outside can aim at that choice, and two copies have the same one.
- **A token is 40 bits** of an HMAC under the server lookup key, with a label of its own, its kind and the version of that kind. No word is stored or logged.
- **An example** is a message with its label, spam or wanted. `spam_examples` (op-logged, `account.db`): message id, label, source (`User`, `Kept`, `Import`), time, position of its last op, tokens, picture hashes; 7 KB at most, 5 KB without pictures. It outlives the message.
- **The newest 1,000 examples of each label** are kept, by the time they were learned. The oldest leaves in the batch that adds one, and its counts with it. One older than all those kept is not added. Nothing else is ever evicted: the counts are always the sum of the examples.
- **Derived,** in `account.db`: `spam_tokens` (token, spam count, wanted count; no row at zero). Rebuilt at once from `spam_examples`, whose indexes give the totals and the pictures.
- **`train` and `untrain`** give the ops and rows for a caller's batch, which also has its watermark. Ops: `RecordExample`, `RelabelExamples`, `ForgetExamples`. Each names the state its caller read, by the position that wrote it. `prepare` refuses the batch when it is another, and the caller reads again. The same label twice gives no op. A batch has 50 examples at most.
- **Combination:** Robinson's `f(w)` on rates for each label, so that 1,000 spam against 50 wanted is no bias; `x` = 0.5, `s` = 1. Tokens at 0.2 or more from 0.5, the 150 farthest, Fisher's method for both sides with an effective size factor of 0.5, and `P = (1 + S - H) / 2`. Fewer than 5 such tokens, or tokens of structure alone, say nothing.
- **Pictures:** an example has the picture when `is_copy_of` says so. All pictures together count as one token.
- **Supplement.** With `n` examples of a label, below 200, `200 - n` virtual ones are added at the server's rates. They fade one by one, so nothing jumps at 200.
- **Points:** `P` from 0.80, 0.95, 0.99 gives 1.5, 3.5, 5. `P` up to 0.05, 0.01 gives -2, -3, and only when the aligned domain of the author is itself among the tokens that speak for the message, from an example of this account. They are multiplied by `share + 0.6 * (1 - share)` with a supplement for both labels, by `share` without. `share` is the smaller number of own examples, up to 200, over 200. Points below zero are multiplied by `share` alone.
- **Hence** this layer alone never files to Junk, and without any training says nothing.
- **Server rates:** `spam_server_tokens`, derived, `global.db`. Each account with 20 examples of a label counts once for that label, by its rates for the tokens in 3 of them or more. For each token the highest rate is left out, the others are averaged. A token needs 3 accounts, and so does a label.
- **Refreshed** once a day in the background, by ranges of the hash, from 100 accounts at most, drawn by a keyed hash of the day; 500,000 rows at most. An account that is destroyed is out of it at the next refresh.
- **Setting** `spam.server_statistics`, on by default, live, audited. Off: not read from the next message on, and emptied.
- **Failure:** a table that waits for its builder, or an account that does not answer in time, is "not evaluated". Never a signal.
- **`explain`** has `P`, the number of own examples, and up to five words of the message that weighed most. A word only the server knows is never named.
- Every limit is in `types::limits`. No token, word or count in a log, a metric or a `Debug` form.

**Never:**
- Learning from a score; statistics shipped with the project; a word in clear in a table or an op; a new dependency; a caller of `train` outside of tests here; a refusal.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Nobody trained | any message | no signal, one read of the totals | N/A |
| 30 spam, 0 wanted | recurring spam | no points without a supplement, 3 at most with it | N/A |
| 199, then 200 examples | the same message | same points, within a tenth | N/A |
| Trained picture comes again, resized, other words | 5 tokens speak, two kinds | points | N/A |
| Thousands of common words after the advertisement | trained account | 0 at least, unless its proved author is wanted | N/A |
| Friend's domain forged | domain is wanted, not aligned | nothing taken away | N/A |
| Two batches from one state | race | the second is refused, nothing written | read again |
| Hostile account trains `invoice` as spam 1,000 times | 5 accounts; 2 accounts | server rate at most that of the next account; no row | N/A |
| Replay of `global.db` | supplement empty | own statistics alone until the refresh | N/A |

</frozen-after-approval>

## Code Map

- `crates/spam/src/layer.rs:89` `AccountLayer`; `facts.rs:114`; `family.rs:36`, without ops today; `record.rs`; `mail.rs`
- `crates/spam/src/content.rs`: `Content` of story 4.7, whose shown text has 64 KB at most; `content/names.rs` `registered`
- `crates/sandbox/src/hash.rs:281` `is_copy_of`
- `crates/store/src/writer.rs:244` `derive`, whose rows see the ops as prepared; `ops.rs` `Rebuild`; `derived_build.rs` `step_derived_build`, `tend_derived`; which also builds a waiting table that is built at once
- `crates/store/src/lib.rs:1344` `lookup_key`
- `crates/tabellarius/src/spam.rs:23` `server_layers`; `settings.rs`; `replay_tests.rs`

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- limits, with assertions: no sum of this layer reaches Junk, an example fits its op
- [x] `crates/spam/src/statistics/` -- `tokens` (pure, fuzzed), `combine` (pure, over any source of counts), `examples` (family, `train`, `untrain`)
- [ ] `crates/spam/src/statistics/` -- `server` (refresh), `layer`
- [ ] `crates/spam` -- the verdict record keeps the `Facts` (Design Notes), in its first format as 4.3 and 4.9 did; `SPAM_RECORD_MAX_BYTES` grows by theirs
- [x] `build_counts` -- builds the waiting table every existing account has after the upgrade, with the step API of `crates/store` as it is
- [ ] `crates/tabellarius` -- layer in service, setting, daily refresh; the build of a waiting table when its account is next used
- [x] golden fixtures, `registered-ids.txt`, replay generator with the three ops, lifecycle: `Content`, while the account exists, `OwningOp` and `AccountDestruction`, with its residue in the op log
- [x] corpus test; `score_mail` and `scripts/score-mail.sh --learn`
- [ ] cost and throughput tiers with an account at its bounds
- [ ] spine AD-4, AD-17 (a table of `global.db` built from the accounts), AD-20; epics 4.11, 4.12, 6.5, 12.5; threat model, `docs/operations`, `docs/testing.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given random trainings, repeated and undone, evictions and a replay, whose messages are gone, then the tables equal a rebuild and a model
- Given a kill at any point of a training, then the example, its counts and the watermark are all there or all absent
- Given any sequence of tokens and counts, then the points stay in their bounds, and no words take it below 0 when the author does not speak for it
- Given an account at its bounds and a warm cache, then a copy costs at most 20 ms at the median, and the tokens of a message for 100 recipients are made once
- Given a deleted account, then nothing of its examples is left in its store, and the next refresh does not have it

## Design Notes

**Where wanted mail comes from: a decision for the owner.** AD-20 trains wanted mail from moves out of Junk alone. A good filter gives a few of those a year, so no account ever has 200, and the supplement, fed by the same, stays empty too. A filter that knows spam alone takes every common word for spam. Recommended: 4.12 also takes as wanted, with the source `Kept`, what the User answered, flagged or filed by hand, and what they read and left out of Junk and Trash for 30 days; only in an account that has moved something to Junk, and up to 200 or the number of its spam examples. A later Junk move relabels it. It gives up "only Junk moves". Without it the layer is safe, and close to silent for whoever imported nothing.

**Pictures.** Two copies differ by some bits, so a hash as one token would miss them. The bands planned in 4.9 find them, but also match other pictures, and a spammer can teach those of a common logo. An account has few enough hashes, some thousands of 64 bytes, to compare each one.

**Size.** At its bounds an account has about 10 MB of examples and up to 2 million rows, 30 MB (not measured yet), after ten years as after two. Most have a few hundred examples. SpamAssassin drops tokens unused for long, and can then rebuild nothing.

**Speed.** These are estimates, to be measured. A copy reads up to 1,000 rows by key, sorted, in one snapshot, and as many of the server while the account has less than 200 of a label: 10 to 15 ms, so 1.5 s for 100 recipients, spread over their copies. On a cold hard disk that may take seconds: the layer is then late. A training writes up to 1,000 pages, 4 MB of WAL, behind the learner; an import trains 50 examples in a batch.

**What the learner reads.** The words come again from the stored message. The facts would need the DNS and the sandbox again, and could differ, so the verdict keeps them. A message without a verdict is trained by its text, without pictures. One destroyed before the learner comes is not trained, and counted.

**A new tokenizer.** Each kind of token has its version. When words change, the author, links and structure of old examples still count. 4.12 reads again the messages that exist; the others match nothing by their words, in both labels alike, and leave with age.

**Private data.** Whoever holds the server key can test a guessed word against a table. A key for each account would not stop them, since they can open its mail, and would make the supplement impossible. Hashes of a deleted message stay until its example leaves, and the documentation says so. Across accounts, a User could learn that at least two others have a word, never who. Below three accounts nothing crosses.

**One hostile User.** In a plain average of three accounts, one that trains `invoice` as spam moves it from 0 to 0.33. Without the highest rate, they move it to what an honest account says at most. Two that act together can poison a token, for 3 points at most.

**The first day.** No statistics are shipped: they would be old, in English, made of the mail of others, and public, so a list of good words for spammers. The other layers do the work, and this one starts with the import (6.5).

**Measures.** The synthetic corpus holds directions, not quality: train on some of a kind, judge the others. `score-mail.sh --learn` sorts the owner's export by date, trains on the older two thirds, judges the rest, with 25 to 1,000 examples of each label and windows of 3 and 5. It prints shares alone, with and without this layer. The constants are fixed on that; if the owner has not run it, they stay initial and the report says so. Points below zero need authentication, which it does not have.

**Criteria read otherwise than written:**
- *"Effective on day one"* is a promise of the whole filter with the import, not of this layer.
- *Supplement below 200* is a share that fades, for each label.
- *Rebuilt from per-account training state:* the server table is built from the counts of the accounts, once a day. That needs no cross-store flow, and one account can be left out.
- *Import (6.5):* its 5,000 messages are more than is kept. It takes the newest 1,000 of each label.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh cost`, `corpus`, `fuzz`, `kills`, `throughput`, `memory` -- expected: exit 0
- `sh tests/e2e/run.sh` -- expected: exit 0
