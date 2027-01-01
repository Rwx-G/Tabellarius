//! What leaves of a message in the queue.

use std::borrow::Cow;
use std::fmt;

use tabellarius_delivery::{TraceError, TraceHeader};
use tabellarius_queue::{
    Answer, AttemptResult, Claim, Notify, OriginalRecipient, OwnCause, QueueError, Returned,
    spool_outbound_body,
};
use tabellarius_store::{Spooled, Store, StoreError};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::OUTBOUND_PIECE_BYTES;

/// A message as it leaves. It borrows what its claim has: with a hundred long
/// addresses a copy would take more than the message.
#[derive(Clone)]
pub struct Outgoing<'a> {
    /// The sender of the envelope; `None` for the null reverse path.
    pub return_path: Option<Cow<'a, str>>,
    /// The recipients.
    pub recipients: Vec<Receiver<'a>>,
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
    /// When the sender wants a report.
    pub notify: Option<Notify>,
    /// The recipient as the first sender wrote it.
    pub original: Option<&'a OriginalRecipient>,
}

/// Shows no address.
impl fmt::Debug for Outgoing<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Outgoing")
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

impl Outgoing<'_> {
    /// How many bytes leave, but for those the protocol adds.
    pub(super) fn size(&self) -> usize {
        self.head.len() + self.text.size()
    }

    /// Whether a server without `SMTPUTF8` cannot take it, whoever it is for.
    pub(super) fn needs_utf8(&self) -> bool {
        let sender = self.return_path.as_deref().unwrap_or_default();
        self.has_utf8_header || !sender.is_ascii()
    }
}

/// Why a message does not leave now.
#[derive(Debug, thiserror::Error)]
pub(super) enum ReleaseError {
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
}

impl ReleaseError {
    /// Whether nothing is wrong with the message: it is closed, the store
    /// closes, or others take the room it needs.
    pub(super) fn is_of_the_moment(&self) -> bool {
        let of_store =
            |error: &StoreError| matches!(error, StoreError::SpoolFull | StoreError::Closed);
        match self {
            Self::Queue(QueueError::MessageClosed { .. } | QueueError::NoSuchMessage { .. }) => {
                true
            }
            Self::Queue(QueueError::MessageBody { source, .. }) => of_store(source),
            Self::Queue(QueueError::Store(error)) | Self::Store(error) => of_store(error),
            Self::Queue(_) | Self::Trace(_) | Self::Address | Self::LineEnds => false,
        }
    }

    /// What its recipients get of one that is not of the moment.
    pub(super) fn result(&self) -> AttemptResult {
        match self {
            Self::LineEnds => AttemptResult::Refused(Answer::Own(OwnCause::LineEnds)),
            _ => AttemptResult::Deferred(Answer::Own(OwnCause::Internal)),
        }
    }
}

/// The message of `claim` as it leaves, to all its recipients. Its body was read
/// whole and checked by then, so nothing begins that could not end.
pub(super) async fn release<'a>(
    store: &Store,
    claim: &'a Claim,
) -> Result<Outgoing<'a>, ReleaseError> {
    let recipients = claim.recipients.iter().map(|claimed| {
        let recipient = &claimed.recipient;
        Ok(Receiver {
            address: written(&recipient.address)?,
            notify: recipient.notify,
            original: recipient.original.as_ref(),
        })
    });
    let recipients = recipients.collect::<Result<_, ReleaseError>>()?;
    let return_path = claim.sender.as_deref().map(written).transpose()?;
    let envelope = &claim.envelope;
    let lines: Vec<&str> = envelope.received.iter().map(String::as_str).collect();
    let head = match lines.is_empty() {
        true => Vec::new(),
        false => TraceHeader::new("Received", &lines)?.as_text().into(),
    };
    let text = spool_outbound_body(store, claim.message).await?;
    let has_utf8_header = check_text(&text).await? || !head.is_ascii();
    Ok(Outgoing {
        return_path,
        recipients,
        has_utf8_header,
        has_eight_bit: envelope.has_eight_bit || !head.is_ascii(),
        head,
        text,
        returned: envelope.returned,
        id: envelope.id.as_deref(),
    })
}

/// `address` with its domain in the form the DNS has. An address literal, which
/// only a sender may have, stays as it is.
fn written(address: &str) -> Result<Cow<'_, str>, ReleaseError> {
    let (local_part, domain) = address.rsplit_once('@').ok_or(ReleaseError::Address)?;
    let is_literal = domain.starts_with('[') && domain.ends_with(']') && domain.is_ascii();
    let typed = domain;
    let domain = match DomainName::parse_typed(domain) {
        Ok(domain) => Cow::from(domain.to_string()),
        Err(_) if is_literal => Cow::from(domain),
        Err(_) => return Err(ReleaseError::Address),
    };
    let is_quoted =
        local_part.len() > 1 && local_part.starts_with('"') && local_part.ends_with('"');
    let ends_it = |character: char| {
        character.is_control() || (!is_quoted && matches!(character, '<' | '>' | ' '))
    };
    if is_quoted && !is_quoted_whole(&local_part[1..local_part.len() - 1]) {
        return Err(ReleaseError::Address);
    }
    if local_part.is_empty() || local_part.contains(ends_it) || domain.contains(['<', '>', ' ']) {
        return Err(ReleaseError::Address);
    }
    Ok(match domain == typed {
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

/// Reads `text` whole: each of its lines ends with CR LF. Returns whether a
/// header of it has a byte past ASCII.
async fn check_text(text: &Spooled) -> Result<bool, ReleaseError> {
    let mut reader = text.reader();
    let mut seen = Seen::default();
    loop {
        let (rest, piece, ()) = reader.piece(OUTBOUND_PIECE_BYTES, ()).await?;
        if piece.is_empty() {
            break;
        }
        seen.push(&piece)?;
        reader = rest;
    }
    seen.end()
}

/// What was seen of a text, which comes in pieces.
#[derive(Default)]
struct Seen {
    has_utf8_header: bool,
    is_past_headers: bool,
    /// Whether its line has anything so far. An empty one first is the end of
    /// no headers.
    is_in_line: bool,
    is_after_cr: bool,
}

impl Seen {
    fn push(&mut self, piece: &[u8]) -> Result<(), ReleaseError> {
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

    fn end(self) -> Result<bool, ReleaseError> {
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
            ("user01@[192.0.2.1]", Some("user01@[192.0.2.1]")),
            ("a>b@example.net", None),
            ("a\r\nDATA@example.net", None),
            ("\"a\r\nDATA\"@example.net", None),
            ("user01@[192.0.2.1>]", None),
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
