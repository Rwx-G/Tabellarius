---
title: 'Story 4.11: Classify with per-account statistics and a server-wide supplement'
type: 'feature'
created: '2026-12-25'
status: 'done'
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
  - *Words* of the subject and of the shown text, never the hidden one: lowercase, in one form for what looks the same (NFKC), without invisible characters, 2 to 32 characters. A longer word gives its length in steps, a run of digits its number of digits. Each word alone, and with each of the two after it, with the gap (OSB, window of 3). Scripts without spaces: each pair of neighbouring characters stands for a word.
  - *Author:* address, domain and display name, each made with whether the proof is denied. A forged friend is thus not the friend, and imported mail, which nobody can check, speaks for the mail that comes.
  - *Headers,* from a closed list: `Reply-To` domain when it differs, `List-Id`, mail program, character set. Never `Received`, `To`, a date, an id, nor a header another filter wrote.
  - *Links and structure:* the `Facts` of the message.
  - *Pictures:* the whole hash.
- **At most 1,000 tokens** a message. Those of the author, headers, links and structure always have a place. At most 200 are of links, 100 of structure, 16 of the header. Of the words, 500 come from the start, the others are those with the lowest hash: nobody outside can aim at that choice, and two copies have the same one.
- **A token is 40 bits** of an HMAC under the server lookup key, with a label of its own, its kind and the version of that kind. No word is stored or logged.
- **An example** is a message with its label, spam or wanted. `spam_examples` (op-logged, `account.db`): message id, label, source (`User`, `Kept`, `Import`, `Obvious`), time, position of its last op, tokens, picture hashes; 7 KB at most, 5 KB without pictures. It outlives the message.
- **1,000 examples of each label** are kept. The first to leave goes in the batch that adds one, and its counts with it; which that is, Notes of the review say. A new one that would be the first is not added. Nothing else is ever evicted: the counts are always the sum of the examples.
- **Derived,** in `account.db`: `spam_tokens` (token, spam count, wanted count; no row at zero). Rebuilt at once from `spam_examples`, whose indexes give the totals and the pictures.
- **`train` and `untrain`** give the ops and rows for a caller's batch, which also has its watermark. Ops: `RecordExample`, `RelabelExamples`, `ForgetExamples`. Each names the state its caller read, by the position that wrote it. `prepare` refuses the batch when it is another, and the caller reads again. The same label twice gives no op. A batch has 50 examples at most.
- **Combination:** Robinson's `f(w)`, `x` = 0.5, `s` = 1. Rates for each label do not make 1,000 spam against 50 wanted no bias: the weight of what was seen has to come from the rates as well, and what chance alone gives the larger label is taken away (Notes of the review). Tokens at 0.2 or more from 0.5, the 150 farthest, Fisher's method for both sides with an effective size factor of 0.5, and `P = (1 + S - H) / 2`. Fewer than 5 such tokens, or tokens of structure alone, say nothing.
- **Pictures:** an example has the picture when `is_copy_of` says so. All pictures together count as one token.
- **Supplement.** With `n` examples of a label, below 200, `200 - n` virtual ones are added at the server's rates. They fade one by one, so nothing jumps at 200.
- **Points:** `P` from 0.80, 0.95, 0.99 gives 1.5, 3.5, 5. `P` up to 0.05, 0.01 gives -2, -3, and only when the author is aligned and this account has more wanted mail than spam of their domain, or of their address where anybody can have one. They are multiplied by `share + 0.6 * (1 - share)` with a supplement for both labels, by `share` without. `share` is the smaller number of own examples, up to 200, over 200. Points below zero are multiplied by `share` alone.
- **Hence** this layer alone never files to Junk, and without any training says nothing.
- **Server rates:** `spam_server_tokens`, derived, `global.db`. Each account with 20 examples of a label counts once for that label, by its rates for the tokens in 3 of them or more. For each token the highest rate is left out, the others are averaged. A token needs 5 accounts, and so does a label.
- **Refreshed** once a day in the background, by ranges of the hash, from 100 accounts at most, drawn by a keyed hash of the day; 500,000 rows at most. An account that is closed or destroyed is out of it at the next refresh.
- **Setting** `spam.server_statistics`, on by default, live, audited. Off: not read from the next message on, and emptied.
- **Failure:** a table that waits for its builder, or an account that does not answer in time, is "not evaluated". Never a signal.
- **`explain`** has `P`, the number of own examples, and up to five words of the message that weighed most. A word is named only when what the account itself learned of it says the same as the verdict.
- Every limit is in `types::limits`. No token, word or count in a log, a metric or a `Debug` form.

**Never:**
- Learning from a score, but for the source `Obvious`: spam the filter was sure of and nobody took out of Junk, which 4.12 alone uses (owner, 2026-12-25); statistics shipped with the project; a word in clear in a table or an op; a new dependency; a caller of `train` outside of tests here; a refusal.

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
| Hostile account trains `invoice` as spam 1,000 times | 5 accounts; 4 accounts | server rate at most that of the next account; no row | N/A |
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
- [x] `crates/spam/src/statistics/` -- `server` (refresh), `layer`
- [x] `crates/spam` -- the verdict record keeps the `Facts` (Design Notes), in its first format as 4.3 and 4.9 did; `SPAM_RECORD_MAX_BYTES` grows by theirs
- [x] `build_counts` -- builds the waiting table every existing account has after the upgrade, with the step API of `crates/store` as it is
- [x] `crates/tabellarius` -- layer in service, setting, daily refresh; the build of a waiting table when its account is next used
- [x] golden fixtures, `registered-ids.txt`, replay generator with the three ops, lifecycle: `Content`, while the account exists, `OwningOp` and `AccountDestruction`, with its residue in the op log
- [x] corpus test; `score_mail` and `scripts/score-mail.sh --learn`
- [x] cost and throughput tiers with an account at its bounds
- [x] spine AD-4, AD-17 (a table of `global.db` built from the accounts), AD-20; epics 4.11, 4.12, 6.5, 12.5; threat model, `docs/operations`, `docs/testing.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given random trainings, repeated and undone, evictions and a replay, whose messages are gone, then the tables equal a rebuild and a model
- Given a kill at any point of a training, then the example, its counts and the watermark are all there or all absent
- Given any sequence of tokens and counts, then the points stay in their bounds, and no words take it below 0 when the author does not speak for it
- Given an account at its bounds and a warm cache, then a copy costs at most 20 ms at the median, and the tokens of a message for 100 recipients are made once
- Given a deleted account, then nothing of its examples is left in its store, and the next refresh does not have it

## Design Notes

**Where wanted mail comes from: a decision for the owner.** AD-20 trains wanted mail from moves out of Junk alone. A good filter gives a few of those a year, so no account ever has 200, and the supplement, fed by the same, stays empty too. A filter that knows spam alone takes every common word for spam. Recommended: 4.12 also takes as wanted, with the source `Kept`, what the User answered, flagged or filed by hand, and what they read and left out of Junk and Trash for 30 days; only in an account that has moved something to Junk, and up to 200 or the number of its spam examples. A later Junk move relabels it. It gives up "only Junk moves". Without it the layer is safe, and close to silent for whoever imported nothing.

**Pictures.** Two copies differ by some bits, so a hash as one token would miss them. The bands planned in 4.9 find them, but also match other pictures, and a spammer can teach those of a common logo. An account has few enough hashes, some thousands of 64 bytes, to compare each one.

**Size.** At its bounds an account has about 10 MB of examples and up to 2 million rows, 30 MB (measured: 51 MB in all, the op log of the trainings included), after ten years as after two. Most have a few hundred examples. SpamAssassin drops tokens unused for long, and can then rebuild nothing.

**Speed.** Measured under Notes of step B. A copy reads up to 1,000 rows by key, sorted, in one snapshot, and as many of the server while the account has less than 200 of a label: 9 to 12 ms, so about 1 s for 100 recipients, spread over their copies. On a cold hard disk that may take seconds: the layer is then late. A training writes up to 1,000 pages, 4 MB of WAL, behind the learner; an import trains 50 examples in a batch.

**What the learner reads.** The words come again from the stored message. The facts would need the DNS and the sandbox again, and could differ, so the verdict keeps them. A message without a verdict is trained by its text, without pictures. One destroyed before the learner comes is not trained, and counted.

**A new tokenizer.** Each kind of token has its version. When words change, the author, links and structure of old examples still count. 4.12 reads again the messages that exist; the others match nothing by their words, in both labels alike, and leave with age.

**Private data.** Whoever holds the server key can test a guessed word against a table. A key for each account would not stop them, since they can open its mail, and would make the supplement impossible. Hashes of a deleted message stay until its example leaves, and the documentation says so. Across accounts, a User could learn that at least four others have a word, never who. Below five accounts nothing crosses.

**One hostile User.** In a plain average of three accounts, one that trains `invoice` as spam moves it from 0 to 0.33. Without the highest rate, they move it to what an honest account says at most. Two that act together can poison a token, for 3 points at most.

**The first day.** No statistics are shipped: they would be old, in English, made of the mail of others, and public, so a list of good words for spammers. The other layers do the work, and this one starts with the import (6.5).

**Measures.** The synthetic corpus holds directions, not quality: train on some of a kind, judge the others. `score-mail.sh --learn` sorts the owner's export by date, trains on the first 0 to 400 messages of each label and judges the later ones with every layer that needs no network. It prints counts and shares alone, for the constants in use and for others. The constants are fixed on that; if the owner has not run it, they stay initial and the report says so. Points below zero need authentication, which it does not have.

**Criteria read otherwise than written:**
- *"Effective on day one"* is a promise of the whole filter with the import, not of this layer.
- *Supplement below 200* is a share that fades, for each label.
- *Rebuilt from per-account training state:* the server table is built from the counts of the accounts, once a day. That needs no cross-store flow, and one account can be left out.
- *Import (6.5):* its 5,000 messages are more than is kept. It takes the newest 1,000 of each label.

## Notes of step B

- **The points are lower than approved,** by the rule that no honest message of the corpus reaches Junk through this layer, alone or without a proof of its author, whatever a small account learned. The honest messages of the corpus as story 4.7 corrects it have up to 5 points from their content and the missing proof. The most for spam is therefore 4.9 in the place of 5. While the account has no more than 200 examples of a label it is 0.49, with the supplement or without, and it grows to 4.9 at 400 (`SPAM_EXAMPLES_SURE`). So the rows of the matrix read: 30 spam and no wanted mail, with a supplement, give 0.49 at most, not 3; and what two accounts poison together is worth as much.
- **What that costs.** Below 200 examples of each label the layer only tips a message that has 5.51 points already. Its use begins past 200, which makes the source `Kept` (or the import) matter more.
- **Sources have a strength:** `Obvious`, `Kept`, `Import`, `User`, the last the strongest. A stronger one replaces the label of a weaker one, or confirms it; a weaker one never changes it, not even in the same batch; of two as strong the later counts. Where there is no room the weakest leave first, then the oldest, so an example of the filter alone never takes the place of one of the User.
- **What the filter judged alone teaches no other account.** `spam_tokens` counts apart how many of the spam examples with a token are `Obvious`, and the averages of the server leave them out of both sides. It costs one small number a row: 2 MB for an account at its bounds. `Kept` counts, for it comes from what a User did with the message, and without it the server would have next to no wanted mail.
- **The verdict has the score of each layer,** those of signals that were left out included. `VerdictRecord::score_without` gives the score without the statistics, so that what is obvious to them never teaches them.
- **The supplement** is `spam_server_tokens`, with `spam_server_labels`, which says for which labels it is complete. A refresh writes it part by part with a pause between two, and begins ten minutes after a start; one that fails is tried again as soon.
- **The verdict** keeps whether the author was proved, beside the facts: a token of the author holds it, and the learner has no other way to know.
- **A message there was no memory to read** is "not evaluated": its header alone would pass for a short message.
- **Measured** (release build, machine shared with other builds): a copy for an account at its bounds 9 to 12 ms at the median, 10 to 22 ms for one in twenty; for an account with 20 examples and the supplement 3.5 ms; 7 s to train 2,000 examples of 1,000 tokens; 53 and 45 messages a second flat out in the throughput tier, whose accounts keep 2,000 examples each.

## Notes of the review

An independent review found that points came from other things than what a message says. Each rule below has a test, most of them in `crates/spam/tests/judging.rs`, on words dealt by a generator.

- **The sizes of the labels say nothing.** Mail dealt at random to 1,000 spam and 400 wanted had 2.15 points on the mean. Two causes. The weight of what was seen came from counts, which are larger on one side; it comes from the rates now, scaled to the smaller label. And a word seen three times is most often in none of the smaller label, by chance alone. So for a token seen that often, what a deal at random would say on the mean is worked out and taken away from the sum. At 400/400, 1,000/400, 400/1,000, 1,000/50 and 1,000/1,000, one word in twenty seen only once, the mean `P` is now 0.49 to 0.56, and none of 300 messages reaches 0.95. The documents of the project, cut in pieces and dealt the same way, get 0.11 points on the mean at 1,000/400.
- **One example is no evidence.** All the points need words that six examples of spam have (`SPAM_EXAMPLES_SEVERAL`): what two, three, four or five have is worth a part of them. A newsletter filed once costs the next issue 1.5 points in the test, not 4.9.
- **What the others lend of a rare word** can be a part of one example. It is rounded, so that the word says as much for spam as against it.
- **A proved author who is wanted weighs against.** The points are multiplied by the share of spam in what the account has of that author. A forged notice, learned as often as one likes, costs the bank nothing once one message of it was wanted.
- **A language is no evidence.** The common words of a language are in nearly all mail of it. The share they have in spam is compared with the part of it they have in wanted mail: from 0.3 to 0.6 the points grow from less than one to all. Below that, the account knows the language, or a kind of mail, from spam alone. It gives up points against spam in a language one never wants: 0.49 is the most.
- **The honest corpus** stays out of Junk, with a proof of the author or without, for accounts of 400 and 1,000 of each label whose spam has every word of it and whose wanted mail is in another language.
- **Where anybody has an address, the domain vouches for nobody.** The list is `content::is_mail_of_anybody`, for 4.12 as well. There the address has to be wanted.
- **Age counts.** By strength alone an account full of imported mail never learned again. The 200 latest examples of a label stay whatever told it, which is as many as an account needs to stand on what is recent alone, and leaves four fifths to the rest. Of the others those older than 395 days leave first: a year, and a month for what comes once a year to come again. Then the weakest, then the oldest. `Obvious` has no share. It takes the place of an old `Import`, and never that of a word of the User, however old. So the order is: old `Obvious`, `Kept`, `Import`; then `Obvious`, old `User`, `Kept`, `Import`, `User`. `train` is given the time for this.
- **What 4.12 has to follow.** Its 400 `Kept` examples fit: 200 always find a place, the others as what is old leaves. Its rule that no word of the User ever leaves for `Kept` does not hold any more: an old one does, and the oldest beyond the latest 200.
- **Five accounts, not three.** With two accounts of their own, a User could find out whether a third has a word. Who has four of five still can. The threat model says so.
- **Closed accounts** teach nobody.
- **The memory** the tokens are made in is borrowed, as that of the other layers. A character that stands for many words cannot make more of them than a text has room for (`SPAM_WORDS_READ_MAX`).

## Notes of the joined layers

- **Few examples and the ordinary signs.** Stories 4.5, 4.7 and 4.8 bound together what honest mail may have against it at 4 points, 5.5 with an author in doubt. With the 0.95 points this layer gave for few examples that came to 6.45: with 199 examples of each label, 1 to 9 of the 70 honest messages were in Junk from an honest client that is badly set up, and up to 60 when the spam of the account had their words. So few examples give 0.49 at most, which an assertion of the build holds to the bound, and `statistics/joined_tests.rs` finds none in Junk. What it costs: nothing up to 200 examples of each label is found by this layer that the others do not find.
- **Many examples** brought honest messages to Junk that had points already: with 400 of each label up to 13 of 140 (70 messages, each without files and with them), and 101 when the spam had their texts. The next notes say what stops it.

## Notes of the known pairs

- **Which messages, and why.** Those of the corpus with the words of any letter to customers (`dear customer`, `will`, `can`, `keep`): the few texts of its spam have them four times as often as the few of its honest mail, each alone says little, and 120 of them are taken for as many witnesses. A second kind had `bank` and `click`. They came to 1.5 to 4.9 points, beside up to 5.5 of the client, the layout and the missing proof.
- **How much of that is the corpus.** The words of an account that learned 400 come from some 50 honest and 20 spam texts here, so `customer` or `will` tells them apart as it does not in real mail. On a public collection of real mail (SpamAssassin, 2002 to 2005), an account that had 400 of each label gave more than half a point to 2 of 100 honest messages of kinds it knew. But of the newsletters of an account that never learned from one it did to 3 of 4, and to 1 of 5 nearly all the points. So the risk is real, and it is the first message of a kind.
- **The rule.** Learned words and ordinary signs share one bound, 4.49 points, which with an author in doubt stops below Junk. The points of the words come on top only when at least 20 pairs of words of the message, and 6 of each hundred, are known: in 6 examples of spam and in 1 of 100, and 20 times less common in wanted mail. A pair is rarer than a word, a share of the message is more than a few phrases in a long one, and one of a hundred examples is more than a text that spam carries once. What the other accounts learned makes no pair known.
- **Measured on that collection** with `score-mail.sh --learn`, 400 of each label by date, 3,452 honest messages and 1,219 of spam later, as if each sender had all the ordinary doubts: any learned words 39 honest and 896 spam in Junk, 10 known pairs 11 and 559, 20 known pairs 8 and 377, never 7 and 241. Seven honest and 241 spam are there without any example. As the messages are, without a client: 2 and 241, 2 and 229, 1 and 218, 1 and 210.
- **The price** is spam: of what learned words found beside ordinary doubts, a fifth is left. The setting with 10 pairs keeps half for four honest messages more. The owner chooses with their own mail.
- **What is left.** A sender who puts the very text of an honest message in one of twenty messages of their spam brings it to Junk beside enough doubts: up to 39 of the 140, against 101 before.
- **A layer that comes later** and gives points for what honest mail does as well has to count in `OrdinarySigns::points`, or its points come on top of the bound. One of the accounts counts in `ordinary::left` (4.12).

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh cost`, `corpus`, `fuzz`, `kills`, `throughput`, `memory` -- expected: exit 0
- `sh tests/e2e/run.sh` -- expected: exit 0
