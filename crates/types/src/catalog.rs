//! What the server tells people, as a code with its parameters: whoever shows a
//! message makes the sentence. `catalog/en.json` has the sentences, in the format
//! of `frontend/ui/src/catalog.ts`, and the pages read the same file. The build
//! reads it, so the server parses none.
//!
//! The sentences of the catalog are English. Each is a text with the places of
//! its parameters, `{host}` for one: a sentence with a plural is refused by the
//! build, for no message needs one yet.

use std::fmt;

/// A piece of a sentence.
enum Part {
    /// This text.
    Text(&'static str),
    /// What the parameter of this name says.
    Place(&'static str),
}

include!(concat!(env!("OUT_DIR"), "/catalog.rs"));

/// Declares the messages, each with its code.
macro_rules! messages {
    ($($(#[$doc:meta])* $name:ident $({ $($param:ident),+ })? = $code:literal,)*) => {
        /// A message of the catalog, with what its sentence is told.
        ///
        /// Parameters may be from a stranger: whoever shows the sentence escapes
        /// it. `Display` gives the English one, and `Debug` the code alone.
        ///
        /// ```
        /// use tabellarius_types::catalog::CatalogMessage;
        ///
        /// let message = CatalogMessage::MailboxUnknown { host: "mx.example.net" };
        /// assert_eq!(message.code(), "delivery.cause.mailbox-unknown");
        /// assert_eq!(message.params(), [("host", "mx.example.net")]);
        /// assert_eq!(message.to_string(), "mx.example.net has no such mailbox.");
        /// ```
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub enum CatalogMessage<'a> {
            $(
                $(#[$doc])*
                $name $({
                    $(
                        #[doc = concat!("What stands for `{", stringify!($param), "}`.")]
                        $param: &'a str,
                    )+
                })?,
            )*
        }

        impl<'a> CatalogMessage<'a> {
            /// The code of every message, with the names of its parameters.
            pub const CODES: &'static [(&'static str, &'static [&'static str])] =
                &[$(($code, &[$($(stringify!($param)),+)?])),*];

            /// Its code: the key of its sentence.
            pub const fn code(self) -> &'static str {
                match self {
                    $(Self::$name { .. } => $code,)*
                }
            }

            /// Its parameters, by their names.
            pub fn params(self) -> Vec<(&'static str, &'a str)> {
                match self {
                    $(Self::$name $({ $($param),+ })? => {
                        vec![$($((stringify!($param), $param)),+)?]
                    })*
                }
            }
        }
    };
}

messages! {
    /// What a report says of a failure that came later.
    AccordingToReport { cause } = "delivery.answer.according-to-report",

    /// The receiver refuses the address of this server.
    AddressBlocked { host } = "delivery.cause.address-blocked",
    /// The same, for what it knows of that address.
    AddressReputation { host } = "delivery.cause.address-reputation",
    /// DKIM does not pass.
    DkimFailed { host } = "delivery.cause.dkim-failed",
    /// The policy of the author has the message refused.
    DmarcFailed { host } = "delivery.cause.dmarc-failed",
    /// The domain has no DMARC policy, and needs one.
    DmarcMissing { host } = "delivery.cause.dmarc-missing",
    /// The receiver refuses the domain for what it knows of it.
    DomainReputation { host } = "delivery.cause.domain-reputation",
    /// What passed is not of the author.
    FromNotAligned { host } = "delivery.cause.from-not-aligned",
    /// There may be no such mailbox.
    MailboxDoubtful { host } = "delivery.cause.mailbox-doubtful",
    /// The mailbox is full.
    MailboxFull = "delivery.cause.mailbox-full",
    /// Nobody uses the mailbox.
    MailboxInactive = "delivery.cause.mailbox-inactive",
    /// There is no such mailbox.
    MailboxUnknown { host } = "delivery.cause.mailbox-unknown",
    /// The recipient gets mail too fast.
    RecipientRate { host } = "delivery.cause.recipient-rate",
    /// The recipient takes mail from some alone.
    RecipientRestricted = "delivery.cause.recipient-restricted",
    /// The address of this server has no name.
    ReverseDns = "delivery.cause.reverse-dns",
    /// The receiver refuses the sender.
    SenderBlocked { host } = "delivery.cause.sender-blocked",
    /// This sender writes too often to this recipient.
    SenderRate { host } = "delivery.cause.sender-rate",
    /// This server, or this sender, sends too fast.
    SendingRate { host } = "delivery.cause.sending-rate",
    /// SPF does not pass.
    SpfFailed = "delivery.cause.spf-failed",
    /// The receiver has doubts about this server.
    SuspiciousActivity { host } = "delivery.cause.suspicious-activity",
    /// The message looks like spam.
    TakenForSpam { host } = "delivery.cause.taken-for-spam",
    /// It was sent without TLS.
    TlsRequired { host } = "delivery.cause.tls-required",
    /// Neither SPF nor DKIM passes.
    Unauthenticated { host } = "delivery.cause.unauthenticated",

    /// The message was given up.
    DeliveryExpired = "delivery.expired",

    /// The connection was lost.
    ConnectionLost = "delivery.own.connection-lost",
    /// Whether there are TLSA records cannot be told.
    DaneUnknown = "delivery.own.dane-unknown",
    /// The TLSA records are not met.
    DaneUnmet = "delivery.own.dane-unmet",
    /// The message cannot be signed.
    DkimKeysUnusable = "delivery.own.dkim-keys-unusable",
    /// There is no such domain.
    DomainAbsent = "delivery.own.domain-absent",
    /// Nobody takes 8-bit text.
    ExtensionMissing = "delivery.own.extension-missing",
    /// This server failed.
    Internal = "delivery.own.internal",
    /// The ends of the lines are not safe.
    LineEnds = "delivery.own.line-ends",
    /// The message is too large.
    MessageTooLarge = "delivery.own.message-too-large",
    /// The MTA-STS policy is not known.
    MtaStsUnknown = "delivery.own.mta-sts-unknown",
    /// The MTA-STS policy is not met.
    MtaStsUnmet = "delivery.own.mta-sts-unmet",
    /// No server has an address.
    NoAddress = "delivery.own.no-address",
    /// The DNS did not answer.
    NoDnsAnswer = "delivery.own.no-dns-answer",
    /// The domain has a null MX.
    NoMx = "delivery.own.no-mx",
    /// The attempt ended too early.
    NoTurn = "delivery.own.no-turn",
    /// Nobody took a connection.
    NotReached = "delivery.own.not-reached",
    /// The MX records lead here.
    OnlyOurselves = "delivery.own.only-ourselves",
    /// TLS failed, and the message could not go without.
    TlsFailed = "delivery.own.tls-failed",
    /// Nobody takes `SMTPUTF8`.
    Utf8Missing = "delivery.own.utf8-missing",

    /// The recipient was suppressed, as an address that is none.
    SuppressedInvalidAddress = "delivery.suppressed.invalid-address",
    /// The recipient was suppressed, as one who had unsubscribed.
    SuppressedUnsubscribed = "delivery.suppressed.unsubscribed",

    /// A connection has classical groups alone, after one that failed.
    ClassicalAfterFailure { host } = "delivery.tls.classical-after-failure",
    /// The same, for what an earlier attempt learned.
    ClassicalRemembered { host } = "delivery.tls.classical-remembered",
    /// A connection has no TLS, after one that failed.
    PlaintextAfterFailure { host } = "delivery.tls.plaintext-after-failure",
    /// The same, for what an earlier attempt learned.
    PlaintextRemembered { host } = "delivery.tls.plaintext-remembered",

    /// The recipient unsubscribed with the link of the message.
    UnsubscribedByLink = "delivery.unsubscribed.link",
    /// The recipient unsubscribed by a mail.
    UnsubscribedByMail = "delivery.unsubscribed.mail",

    /// The page of a link that works, before anything happened.
    UnsubscribeAsks = "unsubscribe.asks",
    /// The button of that page.
    UnsubscribeButton = "unsubscribe.button",
    /// The recipient is unsubscribed.
    UnsubscribeDone = "unsubscribe.done",
    /// The server cannot do it now.
    UnsubscribeLater = "unsubscribe.later",
    /// The link is none of this server.
    UnsubscribeNoSuchLink = "unsubscribe.no-such-link",
    /// The request did not arrive whole.
    UnsubscribeNotRead = "unsubscribe.not-read",
    /// The title of each of these pages.
    UnsubscribeTitle = "unsubscribe.title",
}

/// The English sentence of the message `code`, where `told` gives its parameters
/// by their names: for what shows messages another program made. None when the
/// catalog has no such code, or when a parameter is not told.
///
/// ```
/// use tabellarius_types::catalog::sentence;
///
/// let told = |name: &str| (name == "host").then_some("mx.example.net");
/// let said = sentence("delivery.cause.mailbox-unknown", told);
/// assert_eq!(said.as_deref(), Some("mx.example.net has no such mailbox."));
/// assert_eq!(sentence("delivery.cause.mailbox-unknown", |_| None), None);
/// assert_eq!(sentence("nothing", told), None);
/// ```
pub fn sentence<'a>(code: &str, told: impl Fn(&str) -> Option<&'a str>) -> Option<String> {
    let found = SENTENCES.binary_search_by_key(&code, |(key, _)| key).ok()?;
    let (_, parts) = SENTENCES.get(found)?;
    let parts = parts.iter().map(|part| match part {
        Part::Text(text) => Some(*text),
        Part::Place(name) => told(name),
    });
    parts.collect()
}

impl fmt::Display for CatalogMessage<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let params = self.params();
        let told = |name: &str| {
            let mut params = params.iter();
            params.find_map(|(known, value)| (*known == name).then_some(*value))
        };
        let said = sentence(self.code(), told);
        formatter.write_str(said.as_deref().unwrap_or(self.code()))
    }
}

/// Shows no parameter.
impl fmt::Debug for CatalogMessage<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn places(parts: &[Part]) -> BTreeSet<&str> {
        let places = parts.iter().filter_map(|part| match part {
            Part::Text(_) => None,
            Part::Place(name) => Some(*name),
        });
        places.collect()
    }

    #[test]
    fn each_code_has_its_sentence_with_exactly_its_parameters_and_each_sentence_its_code() {
        let codes: Vec<&str> = CatalogMessage::CODES
            .iter()
            .map(|(code, _)| *code)
            .collect();
        let sentences: Vec<&str> = SENTENCES.iter().map(|(code, _)| *code).collect();
        assert_eq!(codes, sentences, "in the order of the alphabet");
        assert!(codes.is_sorted_by(|one, next| one < next), "no code twice");
        for ((code, params), (_, parts)) in CatalogMessage::CODES.iter().zip(SENTENCES) {
            let params: BTreeSet<&str> = params.iter().copied().collect();
            assert_eq!(places(parts), params, "{code}");
        }
    }

    #[test]
    fn a_sentence_has_what_it_is_told_where_it_names_it() {
        let told = CatalogMessage::AccordingToReport {
            cause: "{host} $& {cause}",
        };
        let said = "According to the report: {host} $& {cause}";
        assert_eq!(told.to_string(), said);
        for (code, params) in CatalogMessage::CODES {
            let said = sentence(code, |name| params.contains(&name).then_some("X"));
            let said = said.expect("a sentence");
            assert!(!said.contains(['{', '}']), "{said}");
            let is_label = [".button", ".title"].iter().any(|it| code.ends_with(it));
            let is_sentence = said.ends_with('.') || said.ends_with('X');
            assert_ne!(is_sentence, is_label, "{said}");
            assert_eq!(said.contains('X'), !params.is_empty(), "{said}");
        }
    }

    #[test]
    fn the_debug_of_a_message_shows_no_parameter() {
        let message = CatalogMessage::MailboxUnknown {
            host: "mx.example.net",
        };
        assert_eq!(format!("{message:?}"), message.code());
    }
}
