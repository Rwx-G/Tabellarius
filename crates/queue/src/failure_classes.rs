//! What a failure for good is about, and so what follows from it (FR-50): an
//! address that is none goes on a Suppression list, a policy of the receiver
//! alerts, and anything else only fails.
//!
//! The codes alone decide. The words of an answer and the name of the server
//! can have an answer be of no class ([`KNOWN_ANSWERS`](crate::KNOWN_ANSWERS)),
//! and never of one: whoever answers writes them as they like.

use std::fmt;

use tabellarius_identity::SuppressionCause;

use crate::bounces::BounceReport;
use crate::known_answers::{KnownAnswer, KnownCause};
use crate::outbound_message::{Answer, AnsweredCommand, EnhancedCode, OwnCause, Reply};

/// What a failure is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureClass {
    /// There is no such address, or it takes no mail.
    InvalidAddress,
    /// The receiver wants no mail of this sender, or of this server.
    Policy,
    /// Anything else.
    Other,
}

impl FailureClass {
    /// Every class.
    pub const ALL: [Self; 3] = [Self::InvalidAddress, Self::Policy, Self::Other];

    /// Why the recipient goes on the Suppression list; none when it does not.
    pub const fn suppresses(self) -> Option<SuppressionCause> {
        match self {
            Self::InvalidAddress => Some(SuppressionCause::InvalidAddress),
            Self::Policy | Self::Other => None,
        }
    }
}

/// The codes of a row of [`FAILURE_CLASSES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codes {
    /// An enhanced code.
    Enhanced {
        /// Its subject.
        subject: u16,
        /// Its detail.
        detail: u16,
    },
    /// Every enhanced code of this subject.
    Subject(u16),
    /// This basic code, without an enhanced one.
    Basic(u16),
    /// Every basic code of a failure for good without an enhanced one, in
    /// answer to what comes before `RCPT`.
    BeforeRecipient,
}

/// A row of [`FAILURE_CLASSES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassRow {
    /// The codes.
    pub codes: Codes,
    /// Their class.
    pub class: FailureClass,
    /// What they say.
    pub meaning: &'static str,
    /// Where that is written.
    pub source: &'static str,
}

const REGISTRY: &str = "https://www.iana.org/assignments/smtp-enhanced-status-codes/";
const RFC_3463: &str = "https://www.rfc-editor.org/rfc/rfc3463";
const RFC_5321: &str = "https://www.rfc-editor.org/rfc/rfc5321#section-4.2.1";
const RFC_7504: &str = "https://www.rfc-editor.org/rfc/rfc7504";
const RFC_7505: &str = "https://www.rfc-editor.org/rfc/rfc7505";

const fn enhanced(
    (subject, detail): (u16, u16),
    class: FailureClass,
    meaning: &'static str,
    source: &'static str,
) -> ClassRow {
    ClassRow {
        codes: Codes::Enhanced { subject, detail },
        class,
        meaning,
        source,
    }
}

/// The codes that have a class of their own; the first row that matches counts.
/// Every other code is of [`FailureClass::Other`]. The sources were read on
/// 2027-01-01.
///
/// Two codes are left out on purpose. A domain that does not exist may have
/// lapsed for a day, and mail to it costs no reputation. A bare 550 is given for
/// an address that is none and for a policy alike.
pub const FAILURE_CLASSES: &[ClassRow] = &[
    enhanced(
        (1, 1),
        FailureClass::InvalidAddress,
        "there is no such mailbox",
        RFC_3463,
    ),
    enhanced(
        (1, 3),
        FailureClass::InvalidAddress,
        "the address of the recipient is not well formed",
        RFC_3463,
    ),
    enhanced(
        (1, 6),
        FailureClass::InvalidAddress,
        "the mailbox moved, and takes no mail here any more",
        RFC_3463,
    ),
    enhanced(
        (1, 10),
        FailureClass::InvalidAddress,
        "the domain says that it takes no mail",
        RFC_7505,
    ),
    enhanced(
        (2, 1),
        FailureClass::InvalidAddress,
        "the mailbox is disabled",
        RFC_3463,
    ),
    ClassRow {
        codes: Codes::Basic(556),
        class: FailureClass::InvalidAddress,
        meaning: "the domain takes no mail",
        source: RFC_7504,
    },
    enhanced(
        (1, 7),
        FailureClass::Policy,
        "the address of the sender is not well formed",
        RFC_3463,
    ),
    enhanced(
        (1, 8),
        FailureClass::Policy,
        "the domain of the sender is refused",
        RFC_3463,
    ),
    ClassRow {
        codes: Codes::Subject(7),
        class: FailureClass::Policy,
        meaning: "security or policy: reputation, content, authentication",
        source: REGISTRY,
    },
    ClassRow {
        codes: Codes::BeforeRecipient,
        class: FailureClass::Policy,
        meaning: "the server or the sender is refused before any recipient was named",
        source: RFC_5321,
    },
];

/// What was made of a failure, with the codes that counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Judgment {
    /// What it is about.
    pub class: FailureClass,
    /// The basic code of the answer, when there is one.
    pub code: Option<u16>,
    /// The enhanced code, when one counts.
    pub enhanced: Option<EnhancedCode>,
}

impl fmt::Display for EnhancedCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}.{}", self.class, self.subject, self.detail)
    }
}

impl From<tabellarius_mime::EnhancedCode> for EnhancedCode {
    fn from(code: tabellarius_mime::EnhancedCode) -> Self {
        Self {
            class: code.class,
            subject: code.subject,
            detail: code.detail,
        }
    }
}

impl EnhancedCode {
    /// Whether it says the class and nothing else, as `5.0.0` does.
    const fn says_nothing(self) -> bool {
        self.subject == 0 && self.detail == 0
    }

    /// Whether it is as final as the basic code `code` is.
    pub(crate) fn agrees_with(self, code: u16) -> bool {
        u16::from(self.class) == code / 100
    }
}

impl AnsweredCommand {
    /// Whether no recipient was named yet when it was answered.
    const fn is_before_recipient(self) -> bool {
        match self {
            Self::Connect | Self::Hello | Self::StartTls | Self::MailFrom => true,
            Self::RcptTo | Self::Data | Self::EndOfData => false,
        }
    }
}

/// What is known of an answer.
struct Told<'a> {
    code: Option<u16>,
    enhanced: Option<EnhancedCode>,
    is_before_recipient: bool,
    host: Option<&'a str>,
    text: &'a str,
}

impl Told<'_> {
    /// Whether it says that the failure is for good.
    fn is_final(&self) -> bool {
        match (self.enhanced, self.code) {
            (Some(enhanced), _) => enhanced.class == 5,
            (None, code) => code.is_some_and(|code| code / 100 == 5),
        }
    }

    fn is_of(&self, codes: Codes) -> bool {
        match (codes, self.enhanced) {
            (Codes::Enhanced { subject, detail }, Some(code)) => {
                (code.subject, code.detail) == (subject, detail)
            }
            (Codes::Subject(subject), Some(code)) => code.subject == subject,
            (Codes::Basic(basic), None) => self.code == Some(basic),
            (Codes::BeforeRecipient, None) => self.is_before_recipient && self.is_final(),
            _ => false,
        }
    }

    fn class(&self) -> FailureClass {
        let known = self.enhanced.and_then(|code| {
            let known = KnownAnswer::find(self.host, code, self.text)?;
            Some(known.cause)
        });
        if let Some(KnownCause::Rate) = known {
            return FailureClass::Other;
        }
        let row = FAILURE_CLASSES.iter().find(|row| {
            // What is said of an address before it was named is not about it, and
            // what may pass does not make it one that is none.
            let is_about_it = self.is_final() && !self.is_before_recipient;
            self.is_of(row.codes) && (row.class != FailureClass::InvalidAddress || is_about_it)
        });
        row.map_or(FailureClass::Other, |row| row.class)
    }

    fn judged(&self) -> Judgment {
        Judgment {
            class: self.class(),
            code: self.code,
            enhanced: self.enhanced,
        }
    }
}

impl Judgment {
    /// What `answer` says of the recipient it was final for, after an attempt
    /// that failed for good.
    ///
    /// The basic code says whether a reply is final, and an enhanced one that
    /// does not agree with it does not count.
    ///
    /// `was_alone` says that the transaction had no other recipient. An answer to
    /// a message that went to several does not say which address is none.
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// use tabellarius_queue::{Answer, AnsweredCommand, EnhancedCode, FailureClass, Judgment, Reply};
    ///
    /// let refused = |detail| {
    ///     Judgment::of_refusal(&Answer::Reply(Arc::new(Reply {
    ///         host: "mx.example.net".into(),
    ///         command: AnsweredCommand::RcptTo,
    ///         code: 550,
    ///         enhanced: Some(EnhancedCode { class: 5, subject: 1, detail }),
    ///         text: "No such user".to_owned(),
    ///         remote_id: None,
    ///     })), true)
    /// };
    /// assert_eq!(refused(1).class, FailureClass::InvalidAddress);
    /// assert_eq!(refused(2).class, FailureClass::Other);
    /// ```
    pub fn of_refusal(answer: &Answer, was_alone: bool) -> Self {
        match answer {
            Answer::Reply(reply) => {
                let judged = of_reply(reply);
                if was_alone || reply.command == AnsweredCommand::RcptTo {
                    judged
                } else {
                    judged.without_invalid_address()
                }
            }
            Answer::Own(OwnCause::NoMx) => Told {
                code: None,
                enhanced: Some(EnhancedCode {
                    class: 5,
                    subject: 1,
                    detail: 10,
                }),
                is_before_recipient: false,
                host: None,
                text: "",
            }
            .judged(),
            Answer::Own(_) => NOTHING_TOLD,
        }
    }

    /// What the last answer before its time was over says of a message. An
    /// address is never none for it.
    pub fn of_expiry(last: Option<&Answer>) -> Self {
        let judged = last.map_or(NOTHING_TOLD, |answer| Self::of_refusal(answer, true));
        judged.without_invalid_address()
    }

    /// What the report of a failure by a receiver that took the message first says
    /// of the recipient. One about another address, such as the one an alias there
    /// leads to, does not say that this one is none.
    ///
    /// Nor does a status when the report repeats an answer that says something
    /// else, which then counts alone: some servers make up `5.1.1` from a bare
    /// 550.
    pub fn of_report(report: &BounceReport) -> Self {
        let by_status = told_by(report).judged();
        let by_answer = answer_in(report).map(|answer| answer.judged());
        let judged = match by_answer {
            Some(answer) if by_status.class == FailureClass::InvalidAddress => answer,
            _ => by_status,
        };
        match report.is_another_address {
            true => judged.without_invalid_address(),
            false => judged,
        }
    }

    fn without_invalid_address(self) -> Self {
        Self {
            class: match self.class {
                FailureClass::InvalidAddress => FailureClass::Other,
                class => class,
            },
            ..self
        }
    }
}

const NOTHING_TOLD: Judgment = Judgment {
    class: FailureClass::Other,
    code: None,
    enhanced: None,
};

fn of_reply(reply: &Reply) -> Judgment {
    Told {
        code: Some(reply.code),
        enhanced: reply.enhanced.filter(|it| it.agrees_with(reply.code)),
        is_before_recipient: reply.command.is_before_recipient(),
        host: Some(&reply.host),
        text: &reply.text,
    }
    .judged()
}

/// What counts of a report: its status, or the answer it repeats when the
/// status says nothing.
fn told_by(report: &BounceReport) -> Told<'_> {
    let by_status = |code| told_in(report, code, report.status);
    match report.status {
        Some(status) if !status.says_nothing() => {
            by_status(report.code.filter(|&code| status.agrees_with(code)))
        }
        _ => answer_in(report).unwrap_or_else(|| by_status(None)),
    }
}

/// The answer a report repeats. Only one of SMTP has a code.
fn answer_in(report: &BounceReport) -> Option<Told<'_>> {
    let code = report.code?;
    let counts = |it: &EnhancedCode| it.agrees_with(code) && !it.says_nothing();
    Some(told_in(report, Some(code), report.enhanced.filter(counts)))
}

fn told_in(report: &BounceReport, code: Option<u16>, enhanced: Option<EnhancedCode>) -> Told<'_> {
    Told {
        code,
        enhanced,
        is_before_recipient: false,
        host: report.remote_host.as_deref(),
        text: report.text.as_deref().unwrap_or_default(),
    }
}
