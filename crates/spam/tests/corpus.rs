//! The points of the messages of `tests/corpus`, which says what each is there
//! for. `sh scripts/check.sh corpus` prints the shares.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use tabellarius_mime::header_texts;
use tabellarius_spam::{
    AlignedBy, AuthorProof, MessageContent, Score, SenderAuthentication, ServerFindings,
};
use tabellarius_types::limits::SPAM_JUNK_THRESHOLD_DEFAULT;

const JUNK: Score = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);

/// The most an honest message has, unless it says why it has more.
const HONEST: Score = Score::points(4);

struct Judged {
    name: String,
    signals: BTreeSet<String>,
    wanted: BTreeSet<String>,
    says_why: bool,
    score: Score,
    /// What it has when nothing proves its author, the most points of that included:
    /// the server of a small shop has no signature, and its SPF doubts it.
    unproved: Score,
}

fn found(mail: &[u8], proof: AuthorProof) -> ServerFindings {
    MessageContent::found_offline(&tabellarius_mime::read(mail), mail, proof)
}

fn judged(side: &str) -> Vec<Judged> {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let directory = directory.join("tests/corpus").join(side);
    let entries = fs::read_dir(directory).expect("a side of the corpus");
    let mut files: Vec<_> = entries.map(|entry| entry.expect("read").path()).collect();
    files.sort();
    let judged = files.into_iter().map(|file| {
        let name = file.file_stem().expect("a name").display().to_string();
        let mail = fs::read(&file).expect("read");
        let one = |header: &str| {
            let mut texts = header_texts(&mail, header);
            assert!(texts.len() <= 1, "{name}: {header}");
            texts.pop()
        };
        let proof = match one("X-Corpus-Proof").as_deref() {
            Some("aligned") => AuthorProof::Aligned(AlignedBy::Dkim),
            Some("not-aligned") => AuthorProof::NotAligned,
            Some("undetermined") => AuthorProof::Undetermined,
            other => panic!("{name}: no proof is {other:?}"),
        };
        let wanted = one("X-Corpus-Signals").expect("the signals");
        let wanted = wanted.split(',').map(|name| name.trim().to_owned());
        let unproved = found(&mail, AuthorProof::NotAligned).score();
        let found = found(&mail, proof);
        // What a cap takes away is in the score.
        let signals = found.signals().iter();
        let signals = signals.filter(|signal| signal.score >= Score::ZERO);
        Judged {
            signals: signals.map(|signal| signal.name.clone()).collect(),
            wanted: wanted.filter(|name| !name.is_empty()).collect(),
            says_why: one("X-Corpus-Why").is_some(),
            score: found.score(),
            unproved: unproved + SenderAuthentication::IN_DOUBT,
            name,
        }
    });
    judged.collect()
}

/// Prints each of `messages` with its score, without a proof of its author as
/// well, and how many are in Junk.
fn print(kind: &str, messages: &[&Judged]) {
    let in_junk = |score: fn(&Judged) -> Score| {
        let scores = messages.iter().map(|message| score(message));
        scores.filter(|score| *score >= JUNK).count()
    };
    println!(
        "{kind}: {} of {} in Junk, {} without a proof of the author",
        in_junk(|message| message.score),
        messages.len(),
        in_junk(|message| message.unproved),
    );
    for message in messages {
        let signals: Vec<_> = message.signals.iter().map(String::as_str).collect();
        println!(
            "  {:>5} {:>5}  {}: {}",
            message.score.to_string(),
            message.unproved.to_string(),
            message.name,
            signals.join(", ")
        );
    }
}

#[test]
fn each_message_has_the_signals_it_is_there_for() {
    let (spam, ham) = (judged("spam"), judged("ham"));
    let (pictures, others): (Vec<_>, Vec<_>) = spam
        .iter()
        .partition(|message| message.name.starts_with("picture-"));
    println!("With no list, no word learned and no point of another layer:");
    print("Spam in a picture", &pictures);
    print("Other spam", &others);
    print("Honest mail", &ham.iter().collect::<Vec<_>>());
    for message in spam.iter().chain(&ham) {
        assert_eq!(message.signals, message.wanted, "{}", message.name);
    }
    for message in &ham {
        assert!(message.score < JUNK, "{}: {}", message.name, message.score);
        let unproved = message.unproved;
        assert!(unproved < JUNK, "{} unproved: {unproved}", message.name);
        let is_low = message.score <= HONEST;
        assert_eq!(
            !is_low, message.says_why,
            "{}: {}",
            message.name, message.score
        );
    }
}
