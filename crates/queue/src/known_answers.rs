//! What the answers of some receivers mean, where their code alone does not
//! say it: a receiver gives one code to several things, and its words tell
//! them apart.

use crate::outbound_message::EnhancedCode;

/// What a known answer is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnownCause {
    /// The recipient gets mail too fast. Nothing is wrong with its address.
    Rate,
}

/// An answer that is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownAnswer {
    /// The names its servers are at or below.
    pub receivers: &'static [&'static str],
    /// Its code.
    pub code: EnhancedCode,
    /// The words its text has, each of them, in lowercase. A reply repeats its
    /// code at the start of each line, so nothing longer than a word is looked
    /// for.
    pub words: &'static [&'static str],
    /// What it is about.
    pub cause: KnownCause,
    /// The page of the receiver that says so.
    pub source: &'static str,
    /// The day that page was read.
    pub read_on: &'static str,
}

/// The names of the servers that take the mail of Gmail and of Google
/// Workspace.
const GOOGLE: &[&str] = &["google.com", "googlemail.com"];

/// The answers that are known: the first one that matches counts.
pub const KNOWN_ANSWERS: &[KnownAnswer] = &[
    // It has this code for an account that is inactive, too.
    KnownAnswer {
        receivers: GOOGLE,
        code: EnhancedCode {
            class: 5,
            subject: 2,
            detail: 1,
        },
        words: &["receiving", "rate"],
        cause: KnownCause::Rate,
        source: "https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes",
        read_on: "2027-01-01",
    },
];

/// Whether `host` is `name` or below it. A name that only ends with the same
/// letters is another one.
fn is_at_or_below(host: &str, name: &str) -> bool {
    let mut labels = host.trim_end_matches('.').rsplit('.');
    name.rsplit('.').all(|label| {
        labels
            .next()
            .is_some_and(|it| it.eq_ignore_ascii_case(label))
    })
}

impl KnownAnswer {
    /// The row of an answer of the server `host`, with this code and this text.
    ///
    /// No `host` is for a report that names none, as those of qmail and of older
    /// versions of Exim do: the code and the words are enough then. To miss a
    /// row may suppress a live address, and a row never suppresses one.
    ///
    /// ```
    /// use tabellarius_queue::{EnhancedCode, KnownAnswer, KnownCause};
    ///
    /// let code = EnhancedCode { class: 5, subject: 2, detail: 1 };
    /// let text = "The user you are trying to contact is receiving email at a rate that\n\
    ///             5.2.1 prevents additional messages from being delivered.";
    /// let found = |host| KnownAnswer::find(Some(host), code, text).map(|row| row.cause);
    /// assert_eq!(found("gmail-smtp-in.l.google.com"), Some(KnownCause::Rate));
    /// assert_eq!(found("mx.notgoogle.com"), None);
    /// assert!(KnownAnswer::find(None, code, text).is_some());
    /// ```
    pub fn find(host: Option<&str>, code: EnhancedCode, text: &str) -> Option<&'static Self> {
        let has = |wanted: &str| {
            text.split(|character: char| !character.is_alphanumeric())
                .any(|word| word.eq_ignore_ascii_case(wanted))
        };
        KNOWN_ANSWERS.iter().find(|known| {
            let is_theirs = |host| {
                let mut names = known.receivers.iter();
                names.any(|name| is_at_or_below(host, name))
            };
            known.code == code
                && host.is_none_or(is_theirs)
                && known.words.iter().all(|word| has(word))
        })
    }
}
