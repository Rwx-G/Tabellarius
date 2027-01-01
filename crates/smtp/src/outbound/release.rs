//! What leaves of a message in the queue, but for its signatures.

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use tabellarius_crypto::CryptoError;
use tabellarius_delivery::{TraceError, TraceHeader};
use tabellarius_identity::{ChangeError, ListRecipients};
use tabellarius_queue::{
    Answer, AttemptResult, Claim, Notify, OwnCause, QueueError, Returned, spool_outbound_body,
};
use tabellarius_store::{Spooled, Store, StoreError};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::bounce::BounceToken;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::SendingRecipientId;
use tabellarius_types::unsubscribe::Unsubscriber;

use super::list;
use super::signing::{Copies, Outgoing, Signatures, origin_of};
use super::{Event, Site};

/// A message that is about to leave, and is signed next. It borrows what its
/// claim has: with a hundred long addresses a copy would take more than the
/// message.
#[derive(Clone)]
pub struct Unsigned<'a> {
    /// The recipients.
    pub recipients: Arc<[Receiver<'a>]>,
    /// The header lines above the text, each with its end.
    pub head: Vec<u8>,
    /// The text, which was read whole.
    pub text: Spooled,
    /// Whether there is a byte past ASCII in it.
    pub has_eight_bit: bool,
    /// Whether there is one in a header, which takes `SMTPUTF8`.
    pub has_utf8_header: bool,
    /// How much of the message a report returns.
    pub returned: Option<Returned>,
    /// What a report calls the message.
    pub id: Option<&'a str>,
}

/// A recipient as it is named to a server.
#[derive(Clone, PartialEq, Eq)]
pub struct Receiver<'a> {
    /// Its address, whose domain has the form the DNS has.
    pub address: Cow<'a, str>,
    /// The sender of the envelope for it, where its bounces go.
    pub return_path: ReturnPath,
    /// When its server is asked for a report, which is to name this address,
    /// whoever the message is sent on to.
    pub notify: Option<Notify>,
}

/// An address the server makes for the bounces of one recipient. Its text is not
/// kept: a hundred of them would be as long as the envelope.
#[derive(Clone, PartialEq, Eq)]
pub struct ReturnPath {
    /// Its local part.
    pub token: BounceToken,
    /// The domain of the author, the same for every recipient of a message.
    pub domain: Arc<DomainName>,
}

impl fmt::Display for ReturnPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}@{}", self.token, self.domain)
    }
}

/// Shows no address.
impl fmt::Debug for Unsigned<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Unsigned")
            .field("recipients", &self.recipients.len())
            .field("size", &self.size())
            .finish_non_exhaustive()
    }
}

/// Shows no address.
impl fmt::Debug for Receiver<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Receiver").finish_non_exhaustive()
    }
}

impl Receiver<'_> {
    /// Whether a server without `SMTPUTF8` cannot be told of it.
    pub(super) fn needs_utf8(&self) -> bool {
        !self.address.is_ascii()
    }
}

impl Unsigned<'_> {
    /// How many bytes leave, but for those the protocol adds.
    pub(super) fn size(&self) -> usize {
        self.head.len() + self.text.size()
    }
}

/// Why a message does not leave now.
#[derive(Debug, thiserror::Error)]
pub enum ReleaseError {
    /// The message cannot be read.
    #[error(transparent)]
    Queue(#[from] QueueError),
    /// Nor what was read of it.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The lines kept for its `Received` header make none.
    #[error("its Received header cannot be written: {0}")]
    Trace(#[from] TraceError),
    /// An address of its envelope would be read as something else in a command.
    #[error("an address of its envelope cannot be written in a command")]
    Address,
    /// It has a CR or an LF alone: what a server takes for the end of a line
    /// could end the message, and begin another one.
    #[error("a line of it does not end with CR LF")]
    LineEnds,
    /// The DKIM keys of its author cannot be read.
    #[error("the DKIM keys of its author cannot be read: {0}")]
    Keys(#[from] ChangeError),
    /// None of those that sign can be used. Unsigned, it could be refused for
    /// good.
    #[error("none of the DKIM keys of its author can be used")]
    DkimKeysUnusable,
    /// A key that opened does not sign.
    #[error("it cannot be signed: {0}")]
    Signature(#[from] CryptoError),
    /// Its `From` is not one mailbox, so no domain is that of its bounces.
    #[error("its From is not one mailbox")]
    NoAuthor,
    /// No key signs the bounce tokens yet.
    #[error("there is no key for its return paths yet")]
    NoBounceKey,
    /// No key signs the tokens of an unsubscribe.
    #[error("there is no key for its links to unsubscribe")]
    NoUnsubscribeKey,
    /// A recipient of List mail is not noted as one, so no link can be of them.
    #[error("a recipient of it is not known to its Sending identity")]
    UnknownRecipient,
}

impl ReleaseError {
    /// Whether nothing is wrong with the message: it is closed, the store
    /// closes, others take the room it needs, or the server has no key for it yet.
    pub(super) fn is_of_the_moment(&self) -> bool {
        let of_store =
            |error: &StoreError| matches!(error, StoreError::SpoolFull | StoreError::Closed);
        match self {
            Self::Queue(QueueError::MessageClosed { .. } | QueueError::NoSuchMessage { .. }) => {
                true
            }
            Self::NoBounceKey | Self::NoUnsubscribeKey => true,
            Self::Queue(QueueError::MessageBody { source, .. }) => of_store(source),
            Self::Queue(QueueError::Store(error))
            | Self::Store(error)
            | Self::Keys(ChangeError::Store(error)) => of_store(error),
            Self::Queue(_)
            | Self::Trace(_)
            | Self::Address
            | Self::LineEnds
            | Self::NoAuthor
            | Self::UnknownRecipient
            | Self::Keys(_)
            | Self::DkimKeysUnusable
            | Self::Signature(_) => false,
        }
    }

    /// What its recipients get of one that is not of the moment.
    pub(super) fn result(&self) -> AttemptResult {
        match self {
            Self::LineEnds => AttemptResult::Refused(Answer::Own(OwnCause::LineEnds)),
            Self::DkimKeysUnusable => {
                AttemptResult::Deferred(Answer::Own(OwnCause::DkimKeysUnusable))
            }
            _ => AttemptResult::Deferred(Answer::Own(OwnCause::Internal)),
        }
    }
}

/// A message as it leaves: what was read and signed once for all its recipients.
#[derive(Clone)]
pub(super) enum Released<'a> {
    /// The same for each of them.
    Same(Arc<Outgoing<'a>>),
    /// A copy for each of them.
    List(Arc<ListMail<'a>>),
}

/// List mail: each copy has the link of its recipient, under its signatures.
pub(super) struct ListMail<'a> {
    claim: &'a Claim,
    copies: Copies<'a>,
    /// Of its author, where the addresses of the server are.
    domain: Arc<DomainName>,
    /// The recipients of `claim`, in its order.
    recipients: Vec<SendingRecipientId>,
}

impl<'a> Released<'a> {
    /// Its recipients.
    pub(super) fn recipients(&self) -> &[Receiver<'a>] {
        match self {
            Self::Same(message) => &message.recipients,
            Self::List(list) => &list.copies.message().recipients,
        }
    }

    /// What leaves for the recipient at `place`. The copy of one is made here and
    /// kept nowhere: whoever sends a message has one at a time.
    pub(super) async fn for_recipient(
        &self,
        store: &Arc<Store>,
        site: &Site,
        place: usize,
    ) -> Result<Arc<Outgoing<'a>>, ReleaseError> {
        let list = match self {
            Self::Same(message) => return Ok(Arc::clone(message)),
            Self::List(list) => list,
        };
        let recipient = list.recipients.get(place).copied();
        let claimed = &list.claim.recipients[place];
        let of = Unsubscriber {
            recipient: recipient.ok_or(ReleaseError::UnknownRecipient)?,
            delivery: claimed.delivery,
        };
        let address = AddressKey::of(&claimed.recipient.address).ok_or(ReleaseError::Address)?;
        let token = site.unsubscribes.token(of, list.claim.source, &address);
        let token = token.ok_or(ReleaseError::NoUnsubscribeKey)?;
        let fields = list::fields(&site.web_host, &list.domain, &token);
        let (copy, signatures) = list.copies.with(store, &site.signer, fields).await?;
        signed(site, list.claim, signatures);
        Ok(Arc::new(copy))
    }
}

/// Tells of what is about to leave.
fn signed(site: &Site, claim: &Claim, signatures: Signatures) {
    if signatures == Signatures::None {
        tracing::debug!(message = %claim.message, "an outbound message leaves unsigned");
    }
    (site.happened)(Event::Signed(signatures));
}

/// Whom the links of the message of `claim` are of; `None` when it has none.
async fn list_recipients(
    store: &Store,
    site: &Site,
    claim: &Claim,
) -> Result<Option<Vec<SendingRecipientId>>, ReleaseError> {
    let recipients = claim.recipients.iter();
    let keys = recipients.map(|claimed| AddressKey::of(&claimed.recipient.address));
    let keys = keys.collect::<Option<_>>().ok_or(ReleaseError::Address)?;
    let found = site.unsubscribes.recipients(store, claim.source, keys);
    match found.await? {
        ListRecipients::NotListMail => Ok(None),
        ListRecipients::Of(ids) => {
            let ids = ids.into_iter().collect::<Option<_>>();
            ids.map(Some).ok_or(ReleaseError::UnknownRecipient)
        }
    }
}

/// The message of `claim` as it leaves at `now_unix_ms`, to all its recipients.
/// Its body was read whole and checked by then, so nothing begins that could not
/// end. The signatures come last: they cover the bytes that leave.
///
/// Those are the same for every recipient, whose return path is in the envelope
/// alone, so each signature holds for them all; but for List mail. Each recipient
/// of that gets a copy with a link of their own, in fields above the text, from
/// which those of the submitter are left out. The text is read and hashed once for
/// all the copies.
///
/// Whoever had it sent, the return paths are of the server, and so is what the
/// receivers are asked to report: the failures, each with its recipient, and the
/// header alone.
pub(super) async fn release<'a>(
    store: &Arc<Store>,
    site: &Site,
    now_unix_ms: i64,
    claim: &'a Claim,
) -> Result<Released<'a>, ReleaseError> {
    let envelope = &claim.envelope;
    let lines: Vec<&str> = envelope.received.iter().map(String::as_str).collect();
    let head = match lines.is_empty() {
        true => Vec::new(),
        false => TraceHeader::new("Received", &lines)?.as_text().into(),
    };
    let list = list_recipients(store, site, claim).await?;
    let left_out = list.as_ref().map_or(&[][..], |_| list::OWN_FIELDS);
    let text = spool_outbound_body(store, claim.message, left_out).await?;
    let signer = &site.signer;
    let read = signer.read(store, text.clone(), origin_of(&claim.source));
    let read = read.await?;
    let domain = Arc::new(read.author().ok_or(ReleaseError::NoAuthor)?);
    let recipients = claim.recipients.iter().map(|claimed| {
        let address = written(&claimed.recipient.address)?;
        let token = (site.bounce_token)(claimed.delivery)?.ok_or(ReleaseError::NoBounceKey)?;
        Ok(Receiver {
            return_path: ReturnPath {
                token,
                domain: Arc::clone(&domain),
            },
            notify: Some(Notify {
                success: false,
                failure: true,
                delay: false,
            }),
            address,
        })
    });
    let recipients = recipients.collect::<Result<_, ReleaseError>>()?;
    let message = Unsigned {
        recipients,
        has_utf8_header: !head.is_ascii(),
        has_eight_bit: envelope.has_eight_bit || !head.is_ascii(),
        head,
        text,
        returned: Some(Returned::Headers),
        id: envelope.id.as_deref(),
    };
    if let Some(recipients) = list {
        let copies = signer.finish_copies(store, message, &read, now_unix_ms);
        return Ok(Released::List(Arc::new(ListMail {
            claim,
            copies: copies.await?,
            domain,
            recipients,
        })));
    }
    let (outgoing, signatures) = signer.finish(store, message, &read, now_unix_ms).await?;
    if let Some(signatures) = signatures {
        signed(site, claim, signatures);
    }
    Ok(Released::Same(Arc::new(outgoing)))
}

/// `address` with its domain in the form the DNS has.
fn written(address: &str) -> Result<Cow<'_, str>, ReleaseError> {
    let (local_part, typed) = address.rsplit_once('@').ok_or(ReleaseError::Address)?;
    let domain = DomainName::parse_typed(typed).map_err(|_| ReleaseError::Address)?;
    let is_quoted =
        local_part.len() > 1 && local_part.starts_with('"') && local_part.ends_with('"');
    let ends_it = |character: char| {
        character.is_control() || (!is_quoted && matches!(character, '<' | '>' | ' '))
    };
    if is_quoted && !is_quoted_whole(&local_part[1..local_part.len() - 1]) {
        return Err(ReleaseError::Address);
    }
    if local_part.is_empty() || local_part.contains(ends_it) {
        return Err(ReleaseError::Address);
    }
    Ok(match domain.as_str() == typed {
        true => address.into(),
        false => format!("{local_part}@{domain}").into(),
    })
}

/// Whether what stands between two quotes ends at the second one: a quote in
/// it, or a backslash that takes the last one away, has a server read on.
fn is_quoted_whole(quoted: &str) -> bool {
    let mut is_escaped = false;
    for character in quoted.chars() {
        match character {
            _ if is_escaped => is_escaped = false,
            '\\' => is_escaped = true,
            '"' => return false,
            _ => {}
        }
    }
    !is_escaped
}

/// What was seen of a text, which comes in pieces.
#[derive(Default)]
pub(super) struct Seen {
    has_utf8_header: bool,
    is_past_headers: bool,
    /// Whether its line has anything so far. An empty one first is the end of
    /// no headers.
    is_in_line: bool,
    is_after_cr: bool,
}

impl Seen {
    /// Each of its lines ends with CR LF, or this fails.
    pub(super) fn push(&mut self, piece: &[u8]) -> Result<(), ReleaseError> {
        for &byte in piece {
            if (byte == b'\n') != self.is_after_cr {
                return Err(ReleaseError::LineEnds);
            }
            self.is_after_cr = byte == b'\r';
            match byte {
                b'\n' => {
                    self.is_past_headers |= !self.is_in_line;
                    self.is_in_line = false;
                }
                b'\r' => {}
                _ => {
                    self.is_in_line = true;
                    self.has_utf8_header |= !self.is_past_headers && !byte.is_ascii();
                }
            }
        }
        Ok(())
    }

    /// Whether a header of it has a byte past ASCII.
    pub(super) fn end(self) -> Result<bool, ReleaseError> {
        match self.is_after_cr {
            true => Err(ReleaseError::LineEnds),
            false => Ok(self.has_utf8_header),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_has_its_domain_in_ascii_and_ends_no_command() {
        for (address, expected) in [
            (
                "user01@B\u{fc}cher.example",
                Some("user01@xn--bcher-kva.example"),
            ),
            ("us\u{e9}r@example.net", Some("us\u{e9}r@example.net")),
            ("\"a > b\"@example.net", Some("\"a > b\"@example.net")),
            (r#""a\"b\\"@example.net"#, Some(r#""a\"b\\"@example.net"#)),
            (r#""a"b"@example.net"#, None),
            (r#""a\"@example.net"#, None),
            (r#""a\\"b"@example.net"#, None),
            ("user01@[192.0.2.1]", None),
            ("a>b@example.net", None),
            ("a\r\nDATA@example.net", None),
            ("\"a\r\nDATA\"@example.net", None),
            ("user01@example>.net", None),
            ("user01", None),
            ("@example.net", None),
        ] {
            assert_eq!(written(address).ok().as_deref(), expected, "{address:?}");
        }
    }

    #[test]
    fn a_text_is_looked_at_the_same_however_it_is_cut() {
        for (text, expected) in [
            ("Subject: a\r\n\r\ncaf\u{e9}\r\n", Some(false)),
            ("Subject: caf\u{e9}\r\n\r\na\r\n", Some(true)),
            ("\r\ncaf\u{e9}", Some(false)),
            ("", Some(false)),
            ("a\nb\r\n", None),
            ("a\r\n\n", None),
            ("a\rb\r\n", None),
            ("a\r\r\n", None),
            ("a\r", None),
            ("\n", None),
        ] {
            for at in 0..=text.len() {
                let (first, second) = text.as_bytes().split_at(at);
                let mut seen = Seen::default();
                let read = seen.push(first).and_then(|()| seen.push(second));
                let found = read.and_then(|()| seen.end());
                assert_eq!(found.ok(), expected, "{text:?} cut at {at}");
            }
        }
    }
}
