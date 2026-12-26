//! The messages of `tests/relationship_corpus`, whose `README.md` says what each is there
//! for.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::*;
use crate::authentication::SenderAuthentication;
use crate::content::MessageContent;
use crate::decision::Decision;

struct Judged {
    name: String,
    score: Score,
    decision: Decision,
    warnings: BTreeSet<String>,
}

impl Judged {
    /// The name without the word that says how it is worded.
    fn said(&self) -> &str {
        let name = self.name.trim_end_matches("-clumsy");
        name.trim_end_matches("-polished")
    }
}

async fn judged(site: &Site, side: &str) -> Vec<Judged> {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let directory = directory.join("tests/relationship_corpus").join(side);
    let entries = std::fs::read_dir(directory).expect("a side of the corpus");
    let mut files: Vec<_> = entries.map(|entry| entry.expect("read").path()).collect();
    files.sort();
    let mut all = Vec::new();
    for file in files {
        let name = file.file_stem().expect("a name").display().to_string();
        let bytes = std::fs::read(&file).expect("read");
        let one = |header: &str| match &header_texts(&bytes, header)[..] {
            [text] => text.trim().to_owned(),
            found => panic!("{name}: {} {header}", found.len()),
        };
        let (proof, missing) = match &*one("X-Corpus-Proof") {
            "aligned" => (PROVED, Score::ZERO),
            "not-aligned" => (FORGED, SenderAuthentication::IN_DOUBT),
            other => panic!("{name}: no proof is {other:?}"),
        };
        let message = tabellarius_mime::read(&bytes);
        let mut findings = MessageContent::found_offline(&message, &bytes, proof);
        let report = ServerReport::new().author_proof(proof);
        findings.add("proof", Ok(report.signal("missing", missing, None)));
        let mail = letter(bytes.clone(), LATER);
        let record = judge(site, mail, findings).await;
        let warnings = record.facts.warnings().iter();
        let judged = Judged {
            score: record.score,
            decision: record.decision,
            warnings: warnings.map(|it| it.code().to_owned()).collect(),
            name: name.clone(),
        };
        let wanted = one("X-Corpus-Warnings");
        let wanted = wanted.split(',').map(|name| name.trim().to_owned());
        let wanted: BTreeSet<_> = wanted.filter(|name| !name.is_empty()).collect();
        assert_eq!(judged.warnings, wanted, "{name}");
        assert_eq!(judged.decision.name(), one("X-Corpus-Decision"), "{name}");
        assert!(!one("X-Corpus-About").is_empty(), "{name}");
        all.push(judged);
    }
    all
}

/// `sh scripts/check.sh corpus` prints the shares.
#[tokio::test]
async fn each_message_has_the_warnings_it_is_there_for() {
    let site = site("corpus").await;
    let first = [Warning::FirstFromTheAddress, Warning::FirstFromTheDomain];
    let is_warned = |message: &Judged| {
        let mut told = message.warnings.iter();
        told.any(|warning| !first.iter().any(|first| first.code() == warning))
    };
    let attacks = judged(&site, "attack").await;
    let mut kinds: BTreeMap<&str, [usize; 3]> = BTreeMap::new();
    for attack in &attacks {
        let kind = attack.name.split('-').next().unwrap_or_default();
        let place = match (attack.decision, is_warned(attack)) {
            (Decision::Junk, _) => 0,
            (Decision::Inbox, true) => 1,
            (Decision::Inbox, false) => 2,
        };
        kinds.entry(kind).or_default()[place] += 1;
        assert_eq!(place == 2, kind == "missed", "{}", attack.name);
    }
    for (kind, [junk, warned, missed]) in kinds {
        println!("{kind}: {junk} in Junk, {warned} with a warning alone, {missed} missed");
    }
    let mut wordings: BTreeMap<&str, Vec<&Judged>> = BTreeMap::new();
    for attack in &attacks {
        wordings.entry(attack.said()).or_default().push(attack);
    }
    let mut pairs = 0;
    for same in wordings.values() {
        if let [one, other] = same[..] {
            assert_eq!(one.warnings, other.warnings, "{}", one.said());
            assert_eq!(one.decision, other.decision, "{}", one.said());
            pairs += 1;
        }
    }
    assert!(pairs > 0);
    println!("{pairs} attacks in two wordings, each judged as the other");

    let honest = judged(&site, "honest").await;
    let warned = honest.iter().filter(|message| is_warned(message)).count();
    println!(
        "honest: 0 of {} in Junk, {warned} with a warning",
        honest.len()
    );
    for message in attacks.iter().chain(&honest) {
        println!("  {:>5}  {}", message.score.to_string(), message.name);
    }
    for message in &honest {
        assert_eq!(message.decision, Decision::Inbox, "{}", message.name);
    }
}
