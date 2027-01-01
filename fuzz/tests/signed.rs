//! What the signatures of this server hold against, as the verifier of
//! `mail-auth-tab` sees it. That any message verifies is for the target
//! `dkim_signed`, whose seeds are checked here too.

#![forbid(unsafe_code)]

use tabellarius_fuzz::seeds_dir;
use tabellarius_fuzz::signed::{passes, signatures, signed, signers, verified};
use tabellarius_mime::{COVERED_FIELDS, SEALED_FIELDS};

/// A message with each field that is signed, and its text.
fn message() -> String {
    let names = SEALED_FIELDS.iter().chain(COVERED_FIELDS);
    let fields = names.map(|name| format!("{name}: value of {name}\r\n"));
    fields.chain(["\r\nThe text.\r\n".to_owned()]).collect()
}

fn verdicts(pass: bool) -> Vec<bool> {
    vec![pass; signers().len()]
}

/// What the target starts from, where it does not run.
#[test]
fn a_receiver_passes_each_form_of_a_message() {
    let seeds = std::fs::read_dir(seeds_dir("dkim_signed")).expect("the seeds");
    let verified = seeds.map(|seed| {
        let seed = std::fs::read(seed.expect("read").path()).expect("read");
        verified(&seed).expect("a message")
    });
    assert!(verified.count() > 0);
}

#[test]
fn a_field_that_is_signed_cannot_be_changed_nor_taken_away() {
    let sent = String::from_utf8(signed(message().as_bytes())).expect("text");
    assert_eq!(passes(sent.as_bytes()), verdicts(true));
    for name in SEALED_FIELDS.iter().chain(COVERED_FIELDS) {
        let field = format!("\r\n{name}: value of {name}\r\n");
        assert_eq!(sent.matches(&field).count(), 1, "{name}");
        for other in [format!("\r\n{name}: another\r\n"), "\r\n".to_owned()] {
            let changed = sent.replace(&field, &other);
            assert_eq!(passes(changed.as_bytes()), verdicts(false), "{name}");
        }
    }
    let changed = sent.replace("The text.", "Another text.");
    assert_eq!(passes(changed.as_bytes()), verdicts(false));
}

/// Added on top, as who passes a message on adds it, and below all that is there,
/// where a verifier starts to look: to a message that has the field and to one that
/// has not.
#[test]
fn a_sealed_field_cannot_be_added_and_a_mailing_list_may_add_its_own() {
    let without = "X-Other: a\r\n\r\nThe text.\r\n".to_owned();
    for (text, is_there) in [(message(), true), (without, false)] {
        let sent = String::from_utf8(signed(text.as_bytes())).expect("text");
        let (header, body) = sent.split_once("\r\n\r\n").expect("a body");
        let sealed = SEALED_FIELDS.iter().map(|name| (name, true));
        let covered = COVERED_FIELDS.iter().map(|name| (name, false));
        for (name, is_sealed) in sealed.chain(covered) {
            for written in [format!("{name}:"), format!("{} \t:", name.to_lowercase())] {
                let above = format!("{written} more\r\n{sent}");
                assert_eq!(passes(above.as_bytes()), verdicts(!is_sealed), "{written}");
                let below = format!("{header}\r\n{written} more\r\n\r\n{body}");
                let holds = !is_sealed && !is_there;
                assert_eq!(passes(below.as_bytes()), verdicts(holds), "{written}");
            }
        }
    }
}

/// One that is lost or broken on the way leaves the other as good as it was.
#[test]
fn no_signature_covers_another() {
    let message = message();
    let signatures = signatures(message.as_bytes(), message.len());
    assert_eq!(signatures.len(), signers().len());
    for (at, alone) in signatures.iter().enumerate() {
        let sent = format!("{alone}{message}");
        assert_eq!(passes(sent.as_bytes()), [true]);
        let mut others = signatures.clone();
        others[at] = alone.replacen("t=", "t=1", 1);
        let wanted: Vec<bool> = (0..others.len()).map(|other| other != at).collect();
        let sent = format!("{}{message}", others.concat());
        assert_eq!(passes(sent.as_bytes()), wanted);
    }
}
