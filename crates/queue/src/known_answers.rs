//! What the answers of some receivers mean: the table, and the cause of a failure
//! for who reads a Delivery record.
//!
//! A cause is made when a record is read and is never stored, so a better table
//! explains older records too. Nothing else knows an answer, and an answer that no
//! row is of has no cause: it speaks for itself.

use std::ops::RangeInclusive;

use tabellarius_identity::SuppressionCause;
use tabellarius_types::catalog::CatalogMessage;

use crate::attempts::{AttemptDetail, Downgrade, FallbackCause, Protection, TlsWay};
use crate::bounces::BounceReport;
use crate::failure_classes::Judgment;
use crate::outbound_message::{EnhancedCode, OwnCause, Reply};
use crate::suppressed::SuppressedBy;
use crate::unsubscribes::UnsubscribeWay;

/// What a known answer is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnownCause {
    /// The recipient gets mail too fast. Nothing is wrong with its address.
    Rate,
    /// This server or its sender sends too fast. What the receiver thinks of it is
    /// at stake, so this is no [`Self::Rate`].
    SendingRate,
    /// One sender writes too often to this recipient, whose address is good.
    SenderRate,
    /// The address of this server is refused.
    AddressBlocked,
    /// The same, for its reputation.
    AddressReputation,
    /// The domain of the sender has a low reputation.
    DomainReputation,
    /// The sender is refused for the spam it sent.
    SenderBlocked,
    /// What this server sends looks suspicious.
    SuspiciousActivity,
    /// The message is taken for spam.
    TakenForSpam,
    /// Neither SPF nor DKIM passes.
    Unauthenticated,
    /// SPF does not pass.
    SpfFailed,
    /// DKIM does not pass.
    DkimFailed,
    /// The DMARC policy of the author has the message refused.
    DmarcFailed,
    /// The domain of the sender has no DMARC policy.
    DmarcMissing,
    /// What passed is not of the domain of the author.
    FromNotAligned,
    /// It was sent without TLS.
    TlsRequired,
    /// The address of this server has no name that leads back to it.
    ReverseDns,
    /// The recipient takes mail from some senders alone.
    RecipientRestricted,
    /// The mailbox is full.
    MailboxFull,
    /// There is no such mailbox.
    MailboxUnknown,
    /// There probably is none, and the receiver answers so for other reasons too.
    MailboxDoubtful,
    /// Nobody uses the mailbox any more.
    MailboxInactive,
}

/// The enhanced codes of a row: of one subject, each detail of a range, in a reply
/// of one of the classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownCodes {
    /// The classes: 4 for now, 5 for good.
    pub classes: &'static [u8],
    /// The subject.
    pub subject: u16,
    /// The first detail.
    pub first: u16,
    /// The last one, which may be the same.
    pub last: u16,
}

impl KnownCodes {
    /// The details.
    pub const fn details(self) -> RangeInclusive<u16> {
        self.first..=self.last
    }

    /// Whether `code` is one of them.
    pub fn has(self, code: EnhancedCode) -> bool {
        self.classes.contains(&code.class)
            && self.subject == code.subject
            && self.details().contains(&code.detail)
    }
}

/// An answer that is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownAnswer {
    /// The names its servers are at or below.
    pub receivers: &'static [&'static str],
    /// Its codes.
    pub codes: KnownCodes,
    /// The words its text has, each of them, in lowercase. None where the receiver
    /// uses the code for this alone. A reply repeats its code at the start of each
    /// line, so nothing longer than a word is looked for.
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
/// Those of Exchange Online and of Outlook.com.
const MICROSOFT: &[&str] = &["outlook.com", "mx.microsoft"];

const GOOGLE_PAGE: &str = "https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes";
const MICROSOFT_PAGE: &str = "https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online";
const READ_ON: &str = "2027-01-01";

const NOW: &[u8] = &[4];
const GOOD: &[u8] = &[5];
const BOTH: &[u8] = &[4, 5];

const fn codes(classes: &'static [u8], subject: u16, (first, last): (u16, u16)) -> KnownCodes {
    KnownCodes {
        classes,
        subject,
        first,
        last,
    }
}

const fn google(
    classes: &'static [u8],
    (subject, detail): (u16, u16),
    words: &'static [&'static str],
    cause: KnownCause,
) -> KnownAnswer {
    KnownAnswer {
        receivers: GOOGLE,
        codes: codes(classes, subject, (detail, detail)),
        words,
        cause,
        source: GOOGLE_PAGE,
        read_on: READ_ON,
    }
}

const fn microsoft(
    classes: &'static [u8],
    subject: u16,
    details: (u16, u16),
    words: &'static [&'static str],
    cause: KnownCause,
) -> KnownAnswer {
    KnownAnswer {
        receivers: MICROSOFT,
        codes: codes(classes, subject, details),
        words,
        cause,
        source: MICROSOFT_PAGE,
        read_on: READ_ON,
    }
}

/// The answers that are known: the first one that matches counts. A code that its
/// receiver uses for several things has rows with words, and no row without.
pub const KNOWN_ANSWERS: &[KnownAnswer] = &[
    google(GOOD, (1, 1), &[], KnownCause::MailboxUnknown),
    google(BOTH, (2, 1), &["receiving", "rate"], KnownCause::Rate),
    google(NOW, (2, 1), &["receiving", "quickly"], KnownCause::Rate),
    google(GOOD, (2, 1), &["inactive"], KnownCause::MailboxInactive),
    google(BOTH, (2, 2), &[], KnownCause::MailboxFull),
    google(NOW, (7, 0), &["tls", "required"], KnownCause::TlsRequired),
    google(NOW, (7, 0), &["ptr", "record"], KnownCause::ReverseDns),
    google(
        NOW,
        (7, 0),
        &["reputation", "ip"],
        KnownCause::AddressReputation,
    ),
    google(
        NOW,
        (7, 0),
        &["reputation", "domain"],
        KnownCause::DomainReputation,
    ),
    google(
        GOOD,
        (7, 1),
        &["reputation", "ip"],
        KnownCause::AddressReputation,
    ),
    google(
        GOOD,
        (7, 1),
        &["reputation", "domain"],
        KnownCause::DomainReputation,
    ),
    google(GOOD, (7, 1), &["unsolicited"], KnownCause::TakenForSpam),
    google(
        GOOD,
        (7, 1),
        &["ip", "authorized", "directly"],
        KnownCause::AddressBlocked,
    ),
    google(GOOD, (7, 1), &["rate", "limited"], KnownCause::SendingRate),
    google(NOW, (7, 23), &[], KnownCause::ReverseDns),
    google(GOOD, (7, 25), &[], KnownCause::ReverseDns),
    google(
        BOTH,
        (7, 26),
        &["unauthenticated", "senders"],
        KnownCause::Unauthenticated,
    ),
    google(GOOD, (7, 26), &["dmarc", "policy"], KnownCause::DmarcFailed),
    google(
        GOOD,
        (7, 26),
        &["spf", "hard", "fail"],
        KnownCause::SpfFailed,
    ),
    google(BOTH, (7, 27), &[], KnownCause::SpfFailed),
    google(BOTH, (7, 28), &[], KnownCause::SendingRate),
    google(BOTH, (7, 29), &[], KnownCause::TlsRequired),
    google(BOTH, (7, 30), &[], KnownCause::DkimFailed),
    google(BOTH, (7, 32), &[], KnownCause::FromNotAligned),
    google(NOW, (7, 40), &[], KnownCause::DmarcMissing),
    // It is for a way to sign in that is none, too.
    google(
        GOOD,
        (7, 40),
        &["dmarc", "record"],
        KnownCause::DmarcMissing,
    ),
    microsoft(GOOD, 1, (1, 1), &[], KnownCause::MailboxUnknown),
    microsoft(GOOD, 1, (10, 10), &[], KnownCause::MailboxUnknown),
    microsoft(GOOD, 2, (121, 121), &[], KnownCause::SenderRate),
    microsoft(GOOD, 2, (122, 122), &[], KnownCause::Rate),
    microsoft(
        NOW,
        3,
        (2, 2),
        &["recipient", "thread", "limit"],
        KnownCause::Rate,
    ),
    microsoft(
        GOOD,
        4,
        (1, 1),
        &["recipient", "address", "rejected", "access", "denied"],
        KnownCause::MailboxDoubtful,
    ),
    microsoft(NOW, 7, (26, 26), &[], KnownCause::Unauthenticated),
    microsoft(NOW, 7, (500, 699), &[], KnownCause::SuspiciousActivity),
    microsoft(NOW, 7, (850, 899), &[], KnownCause::SuspiciousActivity),
    microsoft(GOOD, 7, (12, 12), &[], KnownCause::RecipientRestricted),
    microsoft(GOOD, 7, (23, 23), &[], KnownCause::SpfFailed),
    microsoft(GOOD, 7, (25, 25), &[], KnownCause::ReverseDns),
    microsoft(GOOD, 7, (124, 124), &[], KnownCause::RecipientRestricted),
    microsoft(GOOD, 7, (133, 136), &[], KnownCause::RecipientRestricted),
    microsoft(GOOD, 7, (501, 503), &[], KnownCause::SenderBlocked),
    microsoft(GOOD, 7, (507, 507), &[], KnownCause::AddressBlocked),
    microsoft(GOOD, 7, (508, 508), &[], KnownCause::SendingRate),
    microsoft(GOOD, 7, (509, 509), &[], KnownCause::DmarcFailed),
    microsoft(GOOD, 7, (511, 511), &[], KnownCause::AddressBlocked),
    microsoft(GOOD, 7, (513, 513), &[], KnownCause::AddressBlocked),
    microsoft(GOOD, 7, (606, 649), &[], KnownCause::AddressBlocked),
    microsoft(GOOD, 7, (800, 800), &[], KnownCause::SenderBlocked),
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
    /// versions of Exim do: the code and the words of a row that has some are
    /// enough then. To miss a row may suppress a live address, and a row never
    /// suppresses one.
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
            let is_theirs = match host {
                Some(host) => {
                    let mut names = known.receivers.iter();
                    names.any(|name| is_at_or_below(host, name))
                }
                None => !known.words.is_empty(),
            };
            is_theirs && known.codes.has(code) && known.words.iter().all(|word| has(word))
        })
    }
}

impl KnownCause {
    /// What people are told of it, when `host` answered.
    pub const fn message(self, host: &str) -> CatalogMessage<'_> {
        match self {
            Self::Rate => CatalogMessage::RecipientRate { host },
            Self::SendingRate => CatalogMessage::SendingRate { host },
            Self::SenderRate => CatalogMessage::SenderRate { host },
            Self::AddressBlocked => CatalogMessage::AddressBlocked { host },
            Self::AddressReputation => CatalogMessage::AddressReputation { host },
            Self::DomainReputation => CatalogMessage::DomainReputation { host },
            Self::SenderBlocked => CatalogMessage::SenderBlocked { host },
            Self::SuspiciousActivity => CatalogMessage::SuspiciousActivity { host },
            Self::TakenForSpam => CatalogMessage::TakenForSpam { host },
            Self::Unauthenticated => CatalogMessage::Unauthenticated { host },
            Self::SpfFailed => CatalogMessage::SpfFailed,
            Self::DkimFailed => CatalogMessage::DkimFailed { host },
            Self::DmarcFailed => CatalogMessage::DmarcFailed { host },
            Self::DmarcMissing => CatalogMessage::DmarcMissing { host },
            Self::FromNotAligned => CatalogMessage::FromNotAligned { host },
            Self::TlsRequired => CatalogMessage::TlsRequired { host },
            Self::ReverseDns => CatalogMessage::ReverseDns,
            Self::RecipientRestricted => CatalogMessage::RecipientRestricted,
            Self::MailboxFull => CatalogMessage::MailboxFull,
            Self::MailboxUnknown => CatalogMessage::MailboxUnknown { host },
            Self::MailboxDoubtful => CatalogMessage::MailboxDoubtful { host },
            Self::MailboxInactive => CatalogMessage::MailboxInactive,
        }
    }
}

impl OwnCause {
    /// What people are told of it.
    pub const fn message(self) -> CatalogMessage<'static> {
        match self {
            Self::NotReached => CatalogMessage::NotReached,
            Self::NoMx => CatalogMessage::NoMx,
            Self::OnlyOurselves => CatalogMessage::OnlyOurselves,
            Self::MessageTooLarge => CatalogMessage::MessageTooLarge,
            Self::ExtensionMissing => CatalogMessage::ExtensionMissing,
            Self::DomainAbsent => CatalogMessage::DomainAbsent,
            Self::NoAddress => CatalogMessage::NoAddress,
            Self::NoDnsAnswer => CatalogMessage::NoDnsAnswer,
            Self::ConnectionLost => CatalogMessage::ConnectionLost,
            Self::TlsFailed => CatalogMessage::TlsFailed,
            Self::Utf8Missing => CatalogMessage::Utf8Missing,
            Self::Internal => CatalogMessage::Internal,
            Self::LineEnds => CatalogMessage::LineEnds,
            Self::MtaStsUnmet => CatalogMessage::MtaStsUnmet,
            Self::MtaStsUnknown => CatalogMessage::MtaStsUnknown,
            Self::DkimKeysUnusable => CatalogMessage::DkimKeysUnusable,
            Self::DaneUnmet => CatalogMessage::DaneUnmet,
            Self::DaneUnknown => CatalogMessage::DaneUnknown,
            Self::NoTurn => CatalogMessage::NoTurn,
        }
    }
}

impl AttemptDetail {
    /// What people are told of a server that was tried with less than what is
    /// offered first: why. None for one that was not, or that has no TLS, which had
    /// nothing to do with it.
    pub fn fallback(&self) -> Option<CatalogMessage<'_>> {
        use Downgrade::{NoExtensions, NotOffered};
        use FallbackCause::{Failure, Memory};

        if let Protection::Plaintext(NotOffered | NoExtensions) = self.protection {
            return None;
        }
        let host = &*self.mx;
        Some(match self.way {
            TlsWay::Offered => return None,
            TlsWay::Classical(Failure) => CatalogMessage::ClassicalAfterFailure { host },
            TlsWay::Classical(Memory) => CatalogMessage::ClassicalRemembered { host },
            TlsWay::Plaintext(Failure) => CatalogMessage::PlaintextAfterFailure { host },
            TlsWay::Plaintext(Memory) => CatalogMessage::PlaintextRemembered { host },
        })
    }
}

impl UnsubscribeWay {
    /// What people are told of it.
    pub const fn message(self) -> CatalogMessage<'static> {
        match self {
            Self::Link => CatalogMessage::UnsubscribedByLink,
            Self::Mail => CatalogMessage::UnsubscribedByMail,
        }
    }
}

impl SuppressedBy {
    /// What people are told of it.
    pub const fn message(&self) -> CatalogMessage<'static> {
        match self.cause {
            SuppressionCause::InvalidAddress => CatalogMessage::SuppressedInvalidAddress,
            SuppressionCause::Unsubscribed => CatalogMessage::SuppressedUnsubscribed,
        }
    }
}

impl Reply {
    /// Why the server answered so, in words: none when no row of
    /// [`KNOWN_ANSWERS`] is of the answer.
    ///
    /// The enhanced code counts even where the basic one says something else, as in
    /// the `421 5.7.32` of Gmail: this only explains. What suppresses asks that both
    /// agree ([`Judgment::of_refusal`]).
    ///
    /// ```
    /// use tabellarius_queue::{AnsweredCommand, EnhancedCode, Reply};
    ///
    /// let reply = |host: &str| Reply {
    ///     host: host.into(),
    ///     command: AnsweredCommand::EndOfData,
    ///     code: 421,
    ///     enhanced: Some(EnhancedCode { class: 4, subject: 7, detail: 28 }),
    ///     text: "Try again later".to_owned(),
    ///     remote_id: None,
    /// };
    /// let gmail = reply("gmail-smtp-in.l.google.com");
    /// assert_eq!(gmail.cause().map(|it| it.code()), Some("delivery.cause.sending-rate"));
    /// assert_eq!(reply("mx.example.net").cause(), None);
    /// ```
    pub fn cause(&self) -> Option<CatalogMessage<'_>> {
        let known = KnownAnswer::find(Some(&self.host), self.enhanced?, &self.text)?;
        Some(known.cause.message(&self.host))
    }
}

impl BounceReport {
    /// The server the failure is of, as far as the report names one: the one that
    /// refused the message, or the one that gave it up itself.
    pub fn host(&self) -> Option<&str> {
        self.remote_host
            .as_deref()
            .or(self.reporting_host.as_deref())
    }

    /// Why that server failed, as [`Reply::cause`] says it, by the code that counts
    /// for the Suppression list too. What the report says is all there is for it.
    pub fn cause(&self) -> Option<CatalogMessage<'_>> {
        let host = self.host()?;
        let code = Judgment::of_report(self).enhanced?;
        let text = self.text.as_deref().unwrap_or_default();
        let known = KnownAnswer::find(Some(host), code, text)?;
        Some(known.cause.message(host))
    }
}
