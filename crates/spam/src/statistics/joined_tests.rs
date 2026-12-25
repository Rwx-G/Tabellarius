//! The mail of `tests/corpus` through all the layers that give points, for accounts
//! that learned from other mail than what they are asked about.
//!
//! The words of the corpus are dealt again to as many examples as an account has: no
//! message is judged by an account that learned from it, unless a test says so.

use std::sync::Arc;

use tabellarius_mime::header_texts;
use tabellarius_types::id::{AllocatedId, MessageId};
use tabellarius_types::limits::{
    SPAM_EXAMPLES_ENOUGH, SPAM_EXAMPLES_SURE, SPAM_JUNK_THRESHOLD_DEFAULT,
};

use crate::content::Content;
use crate::content::joined_tests::{
    corpus, filter_of, honest_clients, mail, ordinary_files, with_files,
};
use crate::reputation::Reputation;
use crate::statistics::examples::tests::{account_of, site_of, teach_all};
use crate::statistics::tokens::tests::{ALIGNED, tokens_signed};
use crate::test_support::{AT, Site};
use crate::{
    Account, AccountLayer, AccountRound, AuthorProof, Facts, Filter, Mail, Refusals, Score,
};

use super::*;

const JUNK: Score = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);

/// A message is judged by an account that learned from the others: those of its part
/// of the corpus are left out.
const PARTS: usize = 4;

/// How many examples of each label the accounts have: none, few, the most that are
/// few, and enough.
const SIZES: [u32; 4] = [0, 20, SPAM_EXAMPLES_ENOUGH, SPAM_EXAMPLES_SURE];

/// What an account of each size has.
type OfSizes<T> = [T; SIZES.len()];

struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        ((self.0 >> 33) % bound as u64) as usize
    }
}

/// A message of the corpus.
struct Sample {
    name: String,
    bytes: Vec<u8>,
    author: String,
    subject: String,
    words: Vec<String>,
    is_proved: bool,
}

fn samples(side: &str) -> Vec<Sample> {
    let of = |(name, bytes): (String, Vec<u8>)| {
        let header = |field| header_texts(&bytes, field).pop().unwrap_or_default();
        let content = Content::of(&tabellarius_mime::read(&bytes), &bytes);
        let words = content.text.split_whitespace().map(str::to_owned);
        Sample {
            name,
            author: header("From"),
            subject: header("Subject"),
            words: words.collect(),
            is_proved: header("X-Corpus-Proof") == "aligned",
            bytes,
        }
    };
    corpus(side).into_iter().map(of).collect()
}

/// `length` words of one of `samples`, from any place on, and its author and subject.
fn piece(samples: &[&Sample], random: &mut Random, length: usize) -> (String, String, String) {
    let with_words: Vec<_> = samples.iter().filter(|it| !it.words.is_empty()).collect();
    let sample = with_words[random.below(with_words.len())];
    let start = random.below(sample.words.len());
    let words = sample.words.iter().cycle().skip(start).take(length);
    let text = words.cloned().collect::<Vec<_>>().join(" ");
    (sample.author.clone(), sample.subject.clone(), text)
}

/// Has the account `id` learn `size` examples of each label: `wanted`, and `spam`, half
/// of whose words are those of `shared`, if there is any.
async fn learn(
    site: &Site,
    id: u64,
    size: u32,
    (spam, wanted, shared): (&[&Sample], &[&Sample], &[&Sample]),
) {
    let mut random = Random(id);
    let sign = sign_with(site.store());
    let mut examples = Vec::new();
    for number in 0..u64::from(size) {
        for (first, label, from) in [(1, Label::Spam, spam), (10_000, Label::Wanted, wanted)] {
            let (author, subject, mut text) = piece(from, &mut random, 60);
            if label == Label::Spam && !shared.is_empty() {
                text = format!("{text} {}", piece(shared, &mut random, 60).2);
            }
            let example = format!(
                "From: {author}\r\nSubject: {subject}\r\n\
                 Content-Type: text/plain; charset=utf-8\r\n\r\n{text}\r\n"
            );
            let tokens = tokens_signed(&example, &Facts::new(), ALIGNED, &sign);
            let message = MessageId::from_allocated((first + number).try_into().expect("not zero"));
            examples.push(Example::new(message, label, Source::User, AT, &tokens));
        }
    }
    teach_all(site, id, &examples).await;
}

/// The points of all layers, and those of the statistics.
async fn judged(
    site: &Site,
    filter: &Filter,
    mail: &Arc<Mail>,
    accounts: &[u64],
) -> Vec<(Score, Score)> {
    let pool = site.store().blocking();
    let verdict = filter.judge_message(&pool, mail, &[], Refusals::Made).await;
    assert!(verdict.failures.is_empty(), "{:?}", verdict.failures);
    let findings = Arc::new(verdict.findings);
    let mut all = Vec::new();
    for &id in accounts {
        let account = Account {
            id: account_of(id),
            tag: None,
        };
        let judged = filter.judge_account(&pool, mail, &findings, &account).await;
        assert_eq!(judged.failures, []);
        let score = judged.record.score;
        let before = judged.record.score_without(AccountStatistics::NAME);
        let learned = score.in_hundredths() - before.in_hundredths();
        all.push((score, Score::hundredths(learned)));
    }
    all
}

/// The account of the size at `place` that did not learn from this `part`.
fn account_id(place: usize, part: usize) -> u64 {
    (1 + place * PARTS + part) as u64
}

/// A store with an account of each size for each part of the corpus. Half of the words
/// of their spam are those of the honest messages they are asked about when these are
/// `shared`.
async fn taught(name: &str, honest: &[Sample], spam: &[Sample], is_shared: bool) -> Site {
    let site = site_of(name, (SIZES.len() * PARTS) as u64).await;
    for part in 0..PARTS {
        let (_, wanted) = parted(honest, part);
        let (_, of_spam) = parted(spam, part);
        let shared = match is_shared {
            true => parted(honest, part).0,
            false => Vec::new(),
        };
        for (place, size) in SIZES.into_iter().enumerate() {
            let from = (&of_spam[..], &wanted[..], &shared[..]);
            learn(&site, account_id(place, part), size, from).await;
        }
    }
    site
}

/// The samples of this `part`, and the others.
fn parted(samples: &[Sample], part: usize) -> (Vec<&Sample>, Vec<&Sample>) {
    let samples = samples.iter().enumerate();
    let (these, others): (Vec<_>, Vec<_>) = samples.partition(|(at, _)| at % PARTS == part);
    let without_place = |all: Vec<(usize, _)>| all.into_iter().map(|(_, it)| it).collect();
    (without_place(these), without_place(others))
}

/// The accounts of each size that did not learn from the message at `place`.
fn accounts_for(place: usize) -> Vec<u64> {
    let sizes = 0..SIZES.len();
    sizes.map(|size| account_id(size, place % PARTS)).collect()
}

/// All the layers, with the statistics of the accounts of `site`.
fn with_statistics(reputation: &Arc<Reputation>, proof: AuthorProof, site: &Site) -> Filter {
    let learned = AccountStatistics::new(site.store(), || true);
    filter_of(reputation, proof, AccountRound::new().with(learned))
}

/// The proof of the author the corpus gives, or none.
fn proof_of(sample: &Sample, may_be_proved: bool) -> AuthorProof {
    match sample.is_proved && may_be_proved {
        true => ALIGNED,
        false => AuthorProof::NotAligned,
    }
}

/// Beside all that honest mail may have against it, what an account learned from few
/// examples brings no message to Junk, though its spam has the same words. Of an
/// account with enough of them it prints how many are.
#[tokio::test]
async fn no_honest_message_is_in_junk_for_what_few_examples_say() {
    let (honest, spam) = (samples("ham"), samples("spam"));
    let mut in_junk = Vec::new();
    for is_shared in [false, true] {
        let site = taught("joined-honest", &honest, &spam, is_shared).await;
        let mut has_points: OfSizes<bool> = [false; _];
        for (client, stage, check) in honest_clients().await {
            let all_files = ordinary_files().pop().expect("the files");
            for (may_be_proved, (what, files)) in [
                (true, ("no file", Vec::new())),
                (false, ("no file", Vec::new())),
                (false, all_files),
            ] {
                let mut counts: OfSizes<usize> = [0; _];
                for (place, sample) in honest.iter().enumerate() {
                    let proof = proof_of(sample, may_be_proved);
                    let filter = with_statistics(&stage.reputation, proof, &site);
                    let text = match files.is_empty() {
                        true => sample.bytes.clone(),
                        false => with_files(&sample.bytes, &files),
                    };
                    let mail = mail(&text, &check, 1);
                    let judged = judged(&site, &filter, &mail, &accounts_for(place)).await;
                    for (at, (score, learned)) in judged.into_iter().enumerate() {
                        has_points[at] |= learned > Score::ZERO;
                        counts[at] += usize::from(score >= JUNK);
                        if score >= JUNK && SIZES[at] <= SPAM_EXAMPLES_ENOUGH {
                            let (name, size) = (&sample.name, SIZES[at]);
                            in_junk.push(format!("{score} {name}, {client}, {what}, {size}"));
                        }
                    }
                }
                println!(
                    "{client}, {what}, may be proved: {may_be_proved}, words shared with spam: \
                     {is_shared}: with {SIZES:?} examples of each label {counts:?} of {} honest \
                     messages are in Junk",
                    honest.len()
                );
            }
        }
        assert_eq!(has_points, SIZES.map(|size| size > 0));
    }
    assert!(in_junk.is_empty(), "{in_junk:#?}");
}

/// How much of the spam of the corpus is in Junk for an account that learned from other
/// spam of the kind, or from nothing.
#[tokio::test]
async fn an_account_with_enough_examples_finds_more_spam() {
    let (honest, spam) = (samples("ham"), samples("spam"));
    let site = taught("joined-spam", &honest, &spam, false).await;
    for (client, stage, check) in honest_clients().await {
        for may_be_proved in [true, false] {
            let (mut in_pictures, mut others): (OfSizes<usize>, OfSizes<usize>) = ([0; _], [0; _]);
            for (place, sample) in spam.iter().enumerate() {
                let proof = proof_of(sample, may_be_proved);
                let filter = with_statistics(&stage.reputation, proof, &site);
                let mail = mail(&sample.bytes, &check, 1);
                let judged = judged(&site, &filter, &mail, &accounts_for(place)).await;
                let counts = match sample.name.starts_with("picture-") {
                    true => &mut in_pictures,
                    false => &mut others,
                };
                for (count, (score, _)) in counts.iter_mut().zip(judged) {
                    *count += usize::from(score >= JUNK);
                }
            }
            println!(
                "{client}, may be proved: {may_be_proved}: with {SIZES:?} examples of each label \
                 {in_pictures:?} messages of spam in a picture and {others:?} others are in Junk, \
                 of {} in all",
                spam.len()
            );
            let all: Vec<_> = in_pictures
                .iter()
                .zip(others)
                .map(|(one, other)| one + other)
                .collect();
            assert!(all.is_sorted(), "{all:?}");
            assert!(all.first() < all.last(), "{all:?}");
        }
    }
}
