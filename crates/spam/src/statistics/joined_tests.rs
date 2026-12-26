//! The mail of `tests/corpus` through all the layers that give points, for accounts
//! that wrote to a few hundred people, whose names the authors of the honest mail bear,
//! and learned from other mail than what they are asked about.
//!
//! The words of the corpus are dealt again to as many examples as an account has: no
//! message is judged by an account that learned from it, unless a test says so. The
//! corpus has few texts, so each is in many of the examples: a text of the spam of these
//! accounts is known far better than one of real mail, and so is one that spam shares
//! with honest mail.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;

use tabellarius_mime::header_texts;
use tabellarius_types::limits::{
    SPAM_EXAMPLES_ENOUGH, SPAM_EXAMPLES_PER_LABEL_MAX, SPAM_EXAMPLES_SURE,
    SPAM_JUNK_THRESHOLD_DEFAULT,
};

use crate::content::Content;
use crate::content::joined_tests::{
    corpus, filter_of, honest_clients, mail, messages, ordinary_files, with_files,
};
use crate::findings::{AccountFindings, ServerReport};
use crate::ordinary;
use crate::relationship::tests::{judge as who_writes, site as site_of_the_reader, writes_to};
use crate::statistics::tokens::tests::{ALIGNED, sign, tokens_signed};
use crate::test_support::AT;
use crate::test_support::Site;
use crate::{
    AccountLayer, AccountRound, AuthorProof, Facts, Mail, Refusals, Score, ServerFindings, Warning,
};

use super::*;

const JUNK: Score = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);

/// A message is judged by an account that learned from the others: those of its part
/// of the corpus are left out.
const PARTS: usize = 4;

/// How many examples of each label the accounts have: none, few, the most that are
/// few, enough, twice as many, and all that are kept.
const SIZES: [u32; 6] = [
    0,
    20,
    SPAM_EXAMPLES_ENOUGH,
    SPAM_EXAMPLES_SURE,
    2 * SPAM_EXAMPLES_SURE,
    SPAM_EXAMPLES_PER_LABEL_MAX as u32,
];

/// What an account of each size has.
type OfSizes<T> = [T; SIZES.len()];

/// Which words of honest mail the spam of an account has beside its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shared {
    /// None.
    Nothing,
    /// Half of its words are those of honest mail the account never had, and is not
    /// asked about: the words of ordinary business.
    OfOthers,
    /// Half of them are the very texts of the messages the account is asked about.
    OfTheMessages,
}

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
    corpus(side).into_iter().map(sample).collect()
}

fn sample((name, bytes): (String, Vec<u8>)) -> Sample {
    let header = |field| header_texts(&bytes, field).pop().unwrap_or_default();
    let content = Content::of(&tabellarius_mime::read(&bytes), &bytes);
    let words = content.text.split_whitespace().map(str::to_owned);
    Sample {
        name,
        author: header("From"),
        subject: header("Subject"),
        words: words.collect(),
        is_proved: header("X-Corpus-Proof").trim() == "aligned",
        bytes,
    }
}

/// The honest mail of the corpus, each message by somebody who bears the name of a
/// contact of the account, and what looks like an impersonation and is none.
fn honest_samples() -> Vec<Sample> {
    let of_a_namesake = |(number, (name, bytes)): (usize, (String, Vec<u8>))| {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let from = text.lines().find(|line| line.starts_with("From: "));
        let from = from.expect("an author");
        let address = from.rsplit_once('<').map(|(_, address)| address);
        let contact = contact(number * 7 % CONTACTS);
        let shown = match address {
            Some(address) => format!("From: {contact} <{address}"),
            None => from.to_owned(),
        };
        (name, bytes_with(&bytes, from, &shown))
    };
    let namesakes = corpus("ham").into_iter().enumerate().map(of_a_namesake);
    let twins = messages("relationship_corpus/honest");
    namesakes.chain(twins).map(sample).collect()
}

/// `bytes` with `new` in the place of the first `old`, whatever else they hold.
fn bytes_with(bytes: &[u8], old: &str, new: &str) -> Vec<u8> {
    let mut places = bytes.windows(old.len());
    let at = places.position(|window| window == old.as_bytes());
    let at = at.expect("it is there");
    [&bytes[..at], new.as_bytes(), &bytes[at + old.len()..]].concat()
}

/// The people each account wrote to.
const CONTACTS: usize = 300;

/// The name of one of them, which no other has.
fn contact(number: usize) -> String {
    const FIRST: [&str; 20] = [
        "Alice", "Bruno", "Claire", "David", "Elena", "Farid", "Greta", "Hugo", "Irene", "Jonas",
        "Karim", "Laura", "Marco", "Nadia", "Oscar", "Paula", "Quentin", "Rosa", "Simon", "Tara",
    ];
    const LAST: [&str; 15] = [
        "Almeida", "Becker", "Costa", "Dubois", "Eriksen", "Fischer", "Garnier", "Haddad",
        "Ivanov", "Jansen", "Keller", "Lopez", "Moretti", "Novak", "Olsen",
    ];
    format!("{} {}", FIRST[number % 20], LAST[number / 20 % 15])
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

/// What an account learned.
#[derive(Default)]
struct Account {
    examples: Counts,
    tokens: HashMap<u64, Counts>,
}

impl Account {
    fn learn(&mut self, label: Label, tokens: &Tokens) {
        let add = |counts: &mut Counts| match label {
            Label::Spam => counts.spam += 1,
            Label::Wanted => counts.wanted += 1,
        };
        add(&mut self.examples);
        for token in tokens.numbers() {
            add(self.tokens.entry(token).or_default());
        }
    }

    fn compare(&self, tokens: &Tokens) -> Compared {
        let counts = tokens.numbers().map(|token| self.tokens.get(&token));
        let known = Learned {
            examples: self.examples,
            tokens: counts.map(|it| it.copied().unwrap_or_default()).collect(),
            pictures: Counts::default(),
        };
        compare(tokens, &known, &Supplement::default())
    }
}

/// The samples of this `part`, and the others.
fn parted(samples: &[Sample], part: usize) -> (Vec<&Sample>, Vec<&Sample>) {
    let samples = samples.iter().enumerate();
    let (these, others): (Vec<_>, Vec<_>) = samples.partition(|(at, _)| at % PARTS == part);
    let without_place = |all: Vec<(usize, _)>| all.into_iter().map(|(_, it)| it).collect();
    (without_place(these), without_place(others))
}

/// Of each part of the corpus, what accounts of each size that did not learn from it say
/// of its messages, by their names and proofs.
type Said = BTreeMap<(String, bool), Vec<Compared>>;

/// Asks accounts whose spam has the words `shared` says about `asked`: the messages of a
/// part, each with its tokens.
fn said(
    (honest, spam): (&[Sample], &[Sample]),
    shared: Shared,
    asked: &[(usize, (String, bool), Tokens)],
) -> Said {
    let mut said = Said::new();
    for part in 0..PARTS {
        let (these, mut wanted) = parted(honest, part);
        let (_, of_spam) = parted(spam, part);
        let with = match shared {
            Shared::Nothing => Vec::new(),
            Shared::OfTheMessages => these,
            Shared::OfOthers => {
                let is_next = |at: usize| at % PARTS == (part + 1) % PARTS;
                let next = honest.iter().enumerate().filter(|(at, _)| is_next(*at));
                let next: Vec<_> = next.map(|(_, sample)| sample).collect();
                wanted.retain(|it| next.iter().all(|other| other.name != it.name));
                next
            }
        };
        let mut random = Random(part as u64 + 1);
        let mut account = Account::default();
        for size in SIZES {
            for _ in account.examples.spam..size {
                for (label, from) in [(Label::Spam, &of_spam), (Label::Wanted, &wanted)] {
                    let (author, subject, mut text) = piece(from, &mut random, 60);
                    if label == Label::Spam && !with.is_empty() {
                        text = format!("{text} {}", piece(&with, &mut random, 60).2);
                    }
                    let example = format!(
                        "From: {author}\r\nSubject: {subject}\r\n\
                         Content-Type: text/plain; charset=utf-8\r\n\r\n{text}\r\n"
                    );
                    account.learn(
                        label,
                        &tokens_signed(&example, &Facts::new(), ALIGNED, &sign),
                    );
                }
            }
            for (_, name, tokens) in asked.iter().filter(|(of, ..)| of % PARTS == part) {
                let of_sizes = said.entry(name.clone()).or_default();
                of_sizes.push(account.compare(tokens));
            }
        }
    }
    said
}

/// The proof of the author the corpus gives, or none.
fn proof_of(sample: &Sample, may_be_proved: bool) -> AuthorProof {
    match sample.is_proved && may_be_proved {
        true => ALIGNED,
        false => AuthorProof::NotAligned,
    }
}

/// How a message comes: from which client, and what the server layers find.
struct Come {
    client: &'static str,
    name: (String, bool),
    findings: Arc<ServerFindings>,
    /// The points for who writes it, when nothing else has any.
    doubts: Score,
}

/// The points of the doubts about the author of `mail`, of which the server found
/// `found`, when nothing else has any. The account wrote to a [`contact`] of that name.
async fn doubts(site: &Site, mail: &Arc<Mail>, found: &ServerFindings) -> (Score, bool) {
    let report = ServerReport::new().author_proof(found.author_proof());
    let alone = ServerFindings::of_one_layer("proof", report.tell(found.facts().clone()));
    let record = who_writes(site, Arc::clone(mail), alone).await;
    let is_of_a_namesake = record
        .facts
        .warnings()
        .contains(&Warning::NameOfSomebodyKnown);
    (record.score, is_of_a_namesake)
}

/// Each of `samples` as it comes from each honest client, proved if the corpus says so,
/// not proved, and then with all ordinary files as well when it has `files`. With them,
/// the tokens of each.
async fn come(
    samples: &[Sample],
    has_files: bool,
) -> (Vec<Come>, Vec<(usize, (String, bool), Tokens)>) {
    let site = site_of_the_reader("joined-statistics").await;
    let contacts = (0..CONTACTS).map(|number| {
        let address = format!("contact{number}@house{}.example", number % 90);
        (contact(number), address)
    });
    writes_to(&site, &contacts.collect::<Vec<_>>(), AT).await;
    let pool = site.store().blocking();
    let (_, all_files) = ordinary_files().pop().expect("the files");
    let (mut all, mut asked) = (Vec::new(), BTreeMap::new());
    let mut known: BTreeMap<_, (Score, bool)> = BTreeMap::new();
    for (client, stage, check) in honest_clients().await {
        for (place, sample) in samples.iter().enumerate() {
            for (is_proved, with) in [(true, false), (false, false), (false, true)] {
                if with && !has_files {
                    continue;
                }
                let proof = proof_of(sample, is_proved);
                let filter = filter_of(&stage.reputation, proof, AccountRound::new());
                let text = match with {
                    true => with_files(&sample.bytes, &all_files),
                    false => sample.bytes.clone(),
                };
                let mail = mail(&text, &check, 1);
                let judged = filter.judge_message(&pool, &mail, &[], Refusals::Made);
                let verdict = judged.await;
                assert!(verdict.failures.is_empty(), "{:?}", verdict.failures);
                let findings = verdict.findings;
                let what = if with { ", files" } else { "" };
                let name = (format!("{}{what}", sample.name), is_proved);
                asked.entry(name.clone()).or_insert_with(|| {
                    let text = String::from_utf8_lossy(&text);
                    let tokens = tokens_signed(&text, findings.facts(), proof, &sign);
                    (place, name.clone(), tokens)
                });
                let doubts = match known.get(&name) {
                    Some((points, _)) => *points,
                    None => {
                        let found = doubts(&site, &mail, &findings).await;
                        known.insert(name.clone(), found);
                        found.0
                    }
                };
                all.push(Come {
                    client,
                    name,
                    findings,
                    doubts,
                });
            }
        }
    }
    let namesakes = known
        .values()
        .filter(|(_, is_of_a_namesake)| *is_of_a_namesake);
    let namesakes = namesakes.count();
    println!("{namesakes} of {} have the name of a contact", known.len());
    assert!(!has_files || namesakes > known.len() / 2);
    (all, asked.into_values().collect())
}

/// How many messages are in Junk for an account of each size, from the client that
/// brings the most of them there.
#[derive(Default)]
struct InJunk(BTreeMap<(&'static str, bool), OfSizes<usize>>);

impl InJunk {
    fn most(&self) -> OfSizes<usize> {
        let mut most = [0; _];
        for counts in self.0.values() {
            for (most, count) in most.iter_mut().zip(counts) {
                *most = (*most).max(*count);
            }
        }
        most
    }
}

impl fmt::Display for InJunk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}", self.most())
    }
}

/// Those of `all` that are in Junk with these `weights` and what the accounts `said`, and
/// those that would be if nobody looked at who writes.
fn in_junk(all: &[Come], said: &Said, weights: &Weights) -> [InJunk; 2] {
    let mut found = [InJunk::default(), InJunk::default()];
    for come in all {
        for (at, compared) in said[&come.name].iter().enumerate() {
            let mut account = AccountFindings::default();
            let judgement = compared.weighed(weights);
            let report = |left| AccountStatistics::report_of(&judgement, left);
            let report = report(ordinary::left(&come.findings, &account));
            account.add(AccountStatistics::NAME, Ok(report));
            let doubts = come.doubts.min(ordinary::left(&come.findings, &account));
            let score = come.findings.score() + account.score();
            for (found, doubts) in found.iter_mut().zip([doubts, Score::ZERO]) {
                let of_client = found.0.entry((come.client, come.name.1)).or_default();
                of_client[at] += usize::from(score + doubts >= JUNK);
            }
        }
    }
    found
}

/// Beside all that honest mail may have against it, doubts about its author among them,
/// what an account learned brings no message to Junk, however much that is, nor when its spam has the words of ordinary
/// business. When a sender has the very text of an honest message in much of their spam,
/// no account can tell the two apart by their words: then fewer than a third are.
#[tokio::test]
async fn no_honest_message_is_in_junk_for_what_an_account_learned() {
    let (honest, spam) = (honest_samples(), samples("spam"));
    let (all, asked) = come(&honest, true).await;
    let (all_spam, asked_spam) = come(&spam, false).await;
    println!(
        "The most of {} honest messages and of {} of spam in Junk, over the honest clients, \
         proved or not, for {SIZES:?} examples of each label:",
        // Without files and with them.
        2 * honest.len(),
        spam.len()
    );
    for shared in [Shared::Nothing, Shared::OfOthers, Shared::OfTheMessages] {
        let of_honest = said((&honest, &spam), shared, &asked);
        let of_spam = said((&honest, &spam), shared, &asked_spam);
        for (name, weights) in Weights::CHOICES {
            let [found, without] = in_junk(&all, &of_honest, &weights);
            let [spam, spam_without] = in_junk(&all_spam, &of_spam, &weights);
            println!(
                "{shared:?}, {name}: honest {found}, spam {spam}; if nobody looked at who \
                 writes: honest {without}, spam {spam_without}"
            );
            // Without an example, nothing of it is there.
            assert_eq!(found.most()[0], 0);
            assert!(spam.most().iter().all(|count| *count >= spam.most()[0]));
            let bound = match (weights == Weights::IN_USE, weights.decides, shared) {
                (_, Decides::Never, _) => 0,
                (true, _, Shared::Nothing | Shared::OfOthers) => 0,
                (true, _, Shared::OfTheMessages) => 2 * honest.len() / 3,
                _ => continue,
            };
            assert!(found.most().iter().all(|count| *count <= bound), "{found}");
        }
        // The accounts say something of each size, or this would hold nothing.
        for (at, size) in SIZES.iter().enumerate() {
            let has_points = of_honest
                .values()
                .any(|of_sizes| of_sizes[at].weighed(&Weights::IN_USE).points > Score::ZERO);
            assert_eq!(has_points, *size > 0, "{shared:?}, {size}");
        }
    }
}

/// How much of the spam of the corpus is in Junk for an account that learned from other
/// spam of the kind, or from nothing.
#[tokio::test]
async fn an_account_with_enough_examples_finds_more_spam() {
    let (honest, spam) = (honest_samples(), samples("spam"));
    let (all, asked) = come(&spam, false).await;
    let said = said((&honest, &spam), Shared::Nothing, &asked);
    let [found, _] = in_junk(&all, &said, &Weights::IN_USE);
    for ((client, may_be_proved), counts) in &found.0 {
        println!(
            "{client}, may be proved: {may_be_proved}: with {SIZES:?} examples of each label \
             {counts:?} messages of spam are in Junk, of {}",
            spam.len()
        );
    }
    let most = found.most();
    assert!(most.last() > most.first(), "{most:?}");
}
