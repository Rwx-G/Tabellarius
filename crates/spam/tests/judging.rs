//! What accounts that learned enough say of mail nobody taught them, where the
//! sizes of their labels, their languages or one mistake could mislead them.
//!
//! The words are dealt by a generator, so each claim holds for thousands of
//! messages and nothing of anybody's mail is here.

#![forbid(unsafe_code)]

#[path = "support/tokens.rs"]
mod support;

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use support::tokens_of;
use tabellarius_spam::content::Content;
use tabellarius_spam::statistics::{Counts, Judgement, Learned, Supplement, Tokens, judge};
use tabellarius_spam::{AlignedBy, AuthorProof, MessageContent, Score, SenderAuthentication};
use tabellarius_types::limits::{SPAM_EXAMPLES_SEVERAL, SPAM_JUNK_THRESHOLD_DEFAULT};

const ALIGNED: AuthorProof = AuthorProof::Aligned(AlignedBy::Dkim);
const JUNK: Score = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);

/// The kinds of examples a label has, so that few of them are of one topic.
const TOPICS: u64 = 10;

struct Random(u64);

impl Random {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (self.0 >> 33) % bound
    }
}

/// Two languages that share no word.
#[derive(Clone, Copy)]
enum Language {
    One,
    Other,
}

impl Language {
    /// The word `number`, in syllables.
    fn word(self, number: u64) -> String {
        let consonants = match self {
            Self::One => b"bcdfglmnprst",
            Self::Other => b"kvzwhjqxbdgy",
        };
        let mut word = match self {
            Self::One => String::new(),
            // No word of the first has it.
            Self::Other => "w".to_owned(),
        };
        let mut left = number + 7;
        while left > 0 {
            word.push(char::from(consonants[(left % 12) as usize]));
            word.push(char::from(b"aeiou"[(left / 12 % 5) as usize]));
            left /= 60;
        }
        word
    }

    /// `length` words: more than half are the common ones of the language, the
    /// commonest most, a quarter are rarer, some are of the `topic`, and one in
    /// twenty is in no other message.
    fn text(self, random: &mut Random, topic: u64, length: u64) -> String {
        let words = (0..length).map(|_| {
            let number = match random.below(100) {
                0..55 => 150_f64.powf(random.below(1_000) as f64 / 1_000.0) as u64,
                55..75 => 200 + random.below(4_000),
                75..95 => 10_000 + topic * 100 + random.below(100),
                _ => 1_000_000 + random.below(1 << 30),
            };
            self.word(number)
        });
        words.collect::<Vec<_>>().join(" ")
    }
}

fn mail(from: &str, subject: &str, body: &str) -> String {
    format!(
        "From: {from}\r\nSubject: {subject}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
    )
}

/// The address of a person nobody else is.
fn person(number: u64) -> String {
    let name = Language::One.word(number);
    format!("{name} <{name}@{name}.example>")
}

fn tokens(mail: &str, proof: AuthorProof) -> Tokens {
    tokens_of(mail.as_bytes(), proof)
}

/// How many examples have each token.
#[derive(Default)]
struct Examples {
    count: u32,
    tokens: HashMap<u64, u32>,
}

impl Examples {
    fn learn(&mut self, tokens: &Tokens) {
        self.count += 1;
        for token in tokens.numbers() {
            *self.tokens.entry(token).or_default() += 1;
        }
    }

    fn with(&self, token: u64) -> u32 {
        self.tokens.get(&token).copied().unwrap_or(0)
    }
}

#[derive(Default)]
struct Account {
    spam: Examples,
    wanted: Examples,
}

impl Account {
    fn judges(&self, tokens: &Tokens) -> Judgement {
        let counts = tokens.numbers().map(|token| Counts {
            spam: self.spam.with(token),
            wanted: self.wanted.with(token),
        });
        let learned = Learned {
            examples: Counts {
                spam: self.spam.count,
                wanted: self.wanted.count,
            },
            tokens: counts.collect(),
            pictures: Counts::default(),
        };
        judge(tokens, &learned, &Supplement::default())
    }

    fn points(&self, mail: &str) -> Score {
        self.judges(&tokens(mail, ALIGNED)).points
    }

    /// One that has examples of `spam` in the language `of_spam`, and wants mail in
    /// the first one, of other topics.
    fn that_learned(random: &mut Random, (spam, wanted): (u64, u64), of_spam: Language) -> Self {
        let mut account = Self::default();
        for number in 0..spam {
            let topic = TOPICS + number % TOPICS;
            let length = 40 + random.below(80);
            let text = of_spam.text(random, topic, length);
            let subject = of_spam.text(random, topic, 4);
            let example = mail(&person(7_000_000 + number), &subject, &text);
            account.spam.learn(&tokens(&example, ALIGNED));
        }
        for number in 0..wanted {
            let topic = number % TOPICS;
            let length = 20 + random.below(100);
            let text = Language::One.text(random, topic, length);
            let subject = Language::One.text(random, topic, 4);
            let example = mail(&person(5_000 + number % 40), &subject, &text);
            account.wanted.learn(&tokens(&example, ALIGNED));
        }
        account
    }
}

/// Messages of one source, dealt to both labels at random: nothing tells them apart,
/// so neither does an account, whatever the sizes of the labels.
#[test]
fn the_sizes_of_the_labels_alone_say_nothing() {
    const MESSAGES: u32 = 300;
    let mut random = Random(77);
    let mut deal = || {
        let (topic, length) = (random.below(TOPICS), 40 + random.below(80));
        let subject = Language::One.text(&mut random, topic, 4);
        let text = Language::One.text(&mut random, topic, length);
        tokens(
            &mail(&person(random.below(100_000)), &subject, &text),
            ALIGNED,
        )
    };
    for (spam, wanted) in [
        (400, 400),
        (1_000, 400),
        (400, 1_000),
        (1_000, 50),
        (1_000, 1_000),
    ] {
        let mut account = Account::default();
        (0..spam).for_each(|_| account.spam.learn(&deal()));
        (0..wanted).for_each(|_| account.wanted.learn(&deal()));
        let (mut sum, mut points, mut sure) = (0.0, 0, [0, 0]);
        for _ in 0..MESSAGES {
            let judged = account.judges(&deal());
            let probability = judged.probability.unwrap_or(0.5);
            sum += probability;
            points += judged.points.in_hundredths();
            sure[0] += u32::from(probability <= 0.05);
            sure[1] += u32::from(probability >= 0.95);
        }
        let (mean, points) = (
            sum / f64::from(MESSAGES),
            f64::from(points) / f64::from(MESSAGES),
        );
        println!("{spam} and {wanted}: {mean:.3} like spam, {points:.0} hundredths, {sure:?} sure");
        assert!((0.4..0.6).contains(&mean), "{spam} and {wanted}: {mean}");
        assert!(points < 30.0, "{spam} and {wanted}: {points}");
        assert!(sure[1] <= MESSAGES / 50, "{spam} and {wanted}: {sure:?}");
    }
}

/// What it is for: the next message of a kind of spam the account has seen has
/// nearly all the points, and mail from strangers has none.
#[test]
fn what_is_like_much_spam_is_told_from_the_mail_of_strangers() {
    let mut random = Random(4_242);
    for sizes in [(400, 400), (1_000, 400), (400, 1_000), (1_000, 1_000)] {
        let account = Account::that_learned(&mut random, sizes, Language::One);
        let mut found = [0, 0];
        for number in 0..100 {
            for (which, topic) in [
                (0, TOPICS + number % TOPICS),
                (1, number % (2 * TOPICS) + 2 * TOPICS),
            ] {
                let subject = Language::One.text(&mut random, topic, 4);
                let text = Language::One.text(&mut random, topic, 80);
                let message = mail(&person(9_000_000 + number), &subject, &text);
                let points = account.points(&message);
                found[which] += u32::from(points >= Score::hundredths(350));
            }
        }
        println!("{sizes:?}: {found:?} of 100 have most of the points");
        assert!(found[0] >= 67, "{sizes:?}: {found:?}");
        assert!(found[1] <= 2, "{sizes:?}: {found:?}");
    }
}

/// One example is no evidence, and those of an author the account wants weigh against
/// what it filed.
#[test]
fn one_example_alone_decides_nothing() {
    let mut random = Random(31);
    let foot = Language::One.text(&mut random, 90, 40);
    let mut issue = |author: &str| {
        let text = Language::One.text(&mut random, 91, 60);
        mail(author, "news of the week", &format!("{text} {foot}"))
    };
    let shop = "News <news@shop.example>";
    let sizes = (400, 400);
    let known = |filed: u32, wanted: u32, issue: &mut dyn FnMut(&str) -> String| {
        let mut account = Account::that_learned(&mut Random(9), sizes, Language::One);
        (0..filed).for_each(|_| account.spam.learn(&tokens(&issue(shop), ALIGNED)));
        (0..wanted).for_each(|_| account.wanted.learn(&tokens(&issue(shop), ALIGNED)));
        account.points(&issue(shop))
    };
    let mut before = Score::ZERO;
    for filed in 1..=SPAM_EXAMPLES_SEVERAL {
        let points = known(filed, 0, &mut issue);
        println!("{filed} filed: {points}");
        assert!(points >= before, "{filed}: {points} after {before}");
        // Some of its words are in other spam as well.
        let most = [2, 3, 4].get(filed as usize - 1).copied();
        assert!(
            most.is_none_or(|most| points < Score::points(most)),
            "{points}"
        );
        before = points;
    }
    assert_eq!(before, Judgement::MOST_POINTS);
    // The account had one it wanted: half of what it knows of the shop is wanted.
    let one_wanted = known(SPAM_EXAMPLES_SEVERAL, 6, &mut issue);
    assert!(one_wanted < Score::points(3), "{one_wanted}");

    // Forged many times, the notice of a bank is still that of the bank, for one
    // message of it that was wanted.
    let bank = "Bank <info@bank.example>";
    let mut account = Account::that_learned(&mut Random(9), sizes, Language::One);
    for _ in 0..2 * SPAM_EXAMPLES_SEVERAL {
        let forged = tokens(&issue(bank), AuthorProof::NotAligned);
        account.spam.learn(&forged);
    }
    assert!(account.points(&issue(bank)) > Score::points(3));
    account.wanted.learn(&tokens(&issue(bank), ALIGNED));
    assert_eq!(account.points(&issue(bank)), Score::ZERO);
}

/// A message in a language the account has only spam in, or nearly, is not spam for
/// that, whoever wrote it.
#[test]
fn a_language_is_no_evidence() {
    let mut random = Random(8);
    for size in [400, 1_000] {
        let mut account = Account::that_learned(&mut random, (size, size), Language::Other);
        for of_a_hundred in [0, 2, 10, 20] {
            // So much of what it wants is in that language.
            while account.wanted.count * of_a_hundred > (account.wanted.count - size as u32) * 100 {
                let text = Language::Other.text(&mut random, 60, 60);
                let example = mail(&person(u64::from(account.wanted.count)), "", &text);
                account.wanted.learn(&tokens(&example, ALIGNED));
            }
            let mut most = Score::ZERO;
            for number in 0..60 {
                let text = Language::Other.text(&mut random, 70 + number % 5, 10 + number * 2);
                most = most.max(account.points(&mail(&person(8_000 + number), "", &text)));
            }
            println!("{size}, {of_a_hundred} of 100 wanted in it: {most} at most");
            assert!(most < Score::points(1), "{size}, {of_a_hundred}: {most}");
        }
    }
}

/// Accounts whose spam has every word of the honest messages of the corpus, and whose
/// wanted mail is in another language: the worst there can be.
#[test]
fn no_honest_message_is_in_junk_by_what_a_large_account_learned() {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/ham");
    let files = fs::read_dir(directory).expect("the corpus");
    let mut files: Vec<_> = files.map(|file| file.expect("a file").path()).collect();
    files.sort();
    assert!(!files.is_empty());
    let honest: Vec<_> = files
        .iter()
        .map(|path| fs::read(path).expect("read"))
        .collect();
    let mut words = Vec::new();
    for bytes in &honest {
        support::check(bytes);
        let message = tabellarius_mime::read(bytes);
        let content = Content::of(&message, bytes);
        words.extend(content.text.split_whitespace().map(str::to_owned));
    }
    let mut random = Random(5);
    for size in [400, 1_000] {
        let mut account = Account::that_learned(&mut random, (0, size), Language::One);
        for number in 0..size {
            let start = random.below(words.len() as u64) as usize;
            // Pieces as they were written, so their pairs are known as well.
            let piece: Vec<_> = words
                .iter()
                .cycle()
                .skip(start)
                .take(120)
                .cloned()
                .collect();
            let example = mail(
                &person(7_000_000 + number),
                &piece[..4].join(" "),
                &piece.join(" "),
            );
            account
                .spam
                .learn(&tokens(&example, AuthorProof::NotAligned));
        }
        let mut has_points = false;
        for (path, bytes) in files.iter().zip(&honest) {
            let name = path.file_name().expect("a name").display();
            for (proof, of_the_proof) in [
                (ALIGNED, Score::ZERO),
                (
                    AuthorProof::Undetermined,
                    SenderAuthentication::WITHOUT_PROOF,
                ),
                (AuthorProof::NotAligned, SenderAuthentication::WITHOUT_PROOF),
            ] {
                let message = tabellarius_mime::read(bytes);
                let found = MessageContent::found_offline(&message, bytes, proof);
                let others = found.score() + of_the_proof;
                let points = account.judges(&tokens_of(bytes, proof)).points;
                has_points |= points > Score::ZERO;
                assert!(points < Score::points(1), "{name}, {proof:?}: {points}");
                assert!(
                    others + points < JUNK,
                    "{name}, {proof:?}: {others} and {points}"
                );
            }
        }
        assert!(has_points, "it learned nothing of them");
    }
}

/// What one sender at a shared domain wrote does not speak for the next one there.
#[test]
fn a_stranger_where_anybody_has_an_address_is_not_vouched_for() {
    let mut random = Random(3);
    let mut account = Account::that_learned(&mut random, (400, 400), Language::One);
    let mut wanted = Vec::new();
    for domain in ["gmail.com", "company.example"] {
        for number in 0..10 {
            let name = Language::One.word(60_000 + number);
            let text = Language::One.text(&mut random, 3, 120);
            wanted.push(text.clone());
            let example = mail(&format!("{name}@{domain}"), "", &text);
            account.wanted.learn(&tokens(&example, ALIGNED));
        }
    }
    let quoted = &wanted[0];
    let from =
        |author: &str| account.points(&mail(author, "watches", &format!("Buy now\r\n> {quoted}")));
    let known = Language::One.word(60_000);
    assert_eq!(from("stranger777@gmail.com"), Score::ZERO);
    assert_eq!(from(&format!("{known}@gmail.com")), Score::points(-3));
    assert_eq!(from("colleague@company.example"), Score::points(-3));
    assert_eq!(from("stranger777@other.example"), Score::ZERO);
}
