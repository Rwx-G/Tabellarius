//! The tokens of the messages the tests of `mime` have, and what learning from
//! some of `tests/corpus` says of the others.

#![forbid(unsafe_code)]

#[path = "support/tokens.rs"]
mod support;

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use tabellarius_spam::AuthorProof;
use tabellarius_spam::statistics::{Counts, Learned, Supplement, Tokens, judge};

fn files(directory: &str) -> Vec<(String, Vec<u8>)> {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(directory);
    let entries = fs::read_dir(directory).expect("a directory");
    let files = entries.map(|entry| entry.expect("an entry").path());
    let mut files: Vec<_> = files
        .filter(|path| path.is_file())
        .map(|path| {
            let name = path.file_name().expect("a name").display().to_string();
            (name, fs::read(path).expect("a file"))
        })
        .collect();
    files.sort();
    assert!(!files.is_empty());
    files
}

#[test]
fn the_tokens_of_any_message_hold() {
    for (_, page) in files("../mime/tests/markup/mail") {
        support::check(&[&b"Content-Type: text/html\r\n\r\n"[..], &page].concat());
    }
    for (name, mail) in files("../mime/tests/fixtures") {
        println!("{name}");
        for length in [mail.len(), mail.len() / 2, mail.len() / 5] {
            support::check(&mail[..length]);
        }
    }
}

fn learned(tokens: &Tokens, spam: &[&Tokens], wanted: &[&Tokens]) -> Learned {
    let count = |examples: &[&Tokens]| {
        let mut counts: HashMap<u64, u32> = HashMap::new();
        for token in examples.iter().flat_map(|example| example.numbers()) {
            *counts.entry(token).or_default() += 1;
        }
        counts
    };
    let (in_spam, in_wanted) = (count(spam), count(wanted));
    let of = |counts: &HashMap<u64, u32>, token| counts.get(&token).copied().unwrap_or(0);
    let tokens = tokens.numbers().map(|token| Counts {
        spam: of(&in_spam, token),
        wanted: of(&in_wanted, token),
    });
    let number = |examples: &[&Tokens]| u32::try_from(examples.len()).expect("small");
    Learned {
        examples: Counts {
            spam: number(spam),
            wanted: number(wanted),
        },
        tokens: tokens.collect(),
        pictures: Counts::default(),
    }
}

fn others<'s>(side: &'s [(String, Tokens)], name: &str) -> Vec<&'s Tokens> {
    let others = side.iter().filter(|(other, _)| other != name);
    others.map(|(_, tokens)| tokens).collect()
}

/// Each message of the corpus by what the others say: the corpus is far too small
/// for a measure, so this holds the direction alone.
#[test]
fn a_message_is_told_by_the_others_of_its_kind() {
    let read = |side: &str| {
        let files = files(&format!("tests/corpus/{side}")).into_iter();
        let tokens =
            files.map(|(name, mail)| (name, support::tokens_of(&mail, AuthorProof::Undetermined)));
        tokens.collect::<Vec<_>>()
    };
    let (spam, ham) = (read("spam"), read("ham"));
    let mut means = Vec::new();
    for side in [&spam, &ham] {
        let mut sum = 0.0;
        for (name, tokens) in side {
            let known = learned(tokens, &others(&spam, name), &others(&ham, name));
            let judged = judge(tokens, &known, &Supplement::default());
            println!("{:>6.3}  {name}", judged.probability.unwrap_or(0.5));
            sum += judged.probability.unwrap_or(0.5);
        }
        means.push(sum / side.len() as f64);
        println!("mean {:.3}", means[means.len() - 1]);
    }
    assert!(means[0] > 0.5 && means[1] < 0.5, "{means:?}");
}
