//! What the server offers against what the requirements ask of it.

#![forbid(unsafe_code)]

mod client;
mod grammar;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use std::collections::BTreeSet;

use client::Site;

const REQUIREMENTS: &str = include_str!("../../../docs/prd/prd-tabellarius-2026-12-06/prd.md");

/// The revisions and the extensions FR-53 names, as its text has them.
fn required() -> BTreeSet<String> {
    let of_53 = REQUIREMENTS.split("#### FR-53:").nth(1).expect("FR-53");
    let asked = of_53.lines().find(|line| line.contains("IMAP4rev1"));
    let sentence = asked.expect("the extensions").trim_end_matches('.');
    let (_, names) = sentence.split_once("with IMAP4rev1").expect("a list");
    let (revisions, extensions) = names.split_once(':').expect("a list");
    let words = revisions
        .split(' ')
        .filter(|word| word.starts_with("IMAP4"));
    let extensions = extensions.split([',', ' ']);
    words
        .chain(extensions)
        .chain(["IMAP4rev1"])
        .filter(|word| !word.is_empty() && *word != "and")
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn what_the_requirements_name_is_offered() {
    let site = Site::open().await;
    let told = site.client().await.hear("CAPABILITY").await;
    let [told] = &told[..] else {
        panic!("{told:?}");
    };
    let offered: Vec<_> = told.split(' ').skip(2).collect();
    let required = required();
    // The list was read, and not a part of it.
    for name in ["IMAP4rev1", "IMAP4rev2", "IDLE", "LITERAL+", "THREAD"] {
        assert!(required.contains(name), "{name}: {required:?}");
    }
    // RFC 5256: `THREAD` is offered with the name of an algorithm.
    let is_offered = |name: &str| {
        let mut offered = offered.iter();
        offered.any(|one| *one == name || (name == "THREAD" && one.starts_with("THREAD=")))
    };
    let missing: Vec<_> = required.iter().filter(|name| !is_offered(name)).collect();
    assert!(missing.is_empty(), "{missing:?} of {offered:?}");
}
