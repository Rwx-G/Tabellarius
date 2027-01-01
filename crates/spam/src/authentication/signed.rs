//! What the bytes of a message say of who signed it, worked out on a thread
//! of the blocking pool with the keys that are known by then.

use std::pin::pin;
use std::task::{Context, Poll, Waker};

use mail_auth_tab::arc::ArcError;
use mail_auth_tab::dkim::DkimError;
use mail_auth_tab::dkim::verify::is_name_of;
use mail_auth_tab::dmarc::verify::DmarcParameters;
use mail_auth_tab::stream::{MessageStream, StreamedMessage};
use mail_auth_tab::{AuthenticatedMessage, DkimResult, Error, MessageAuthenticator, SpfOutput};
use tabellarius_mime::{
    AddressEntry, AuthenticationResults, authentication_results, fields, has_at_sign,
    written_address_entries,
};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    AUTHENTICATED_HEADER_MAX_BYTES, AUTHENTICATION_COMPARISONS_MAX, AUTHOR_DOMAINS_MAX,
    DKIM_SIGNATURES_MAX,
};

use super::Outcome;
use super::lookups::Known;
use crate::compute::{Budget, Stopped};

/// The bytes hashed between two looks at the time that is left.
const CHUNK_BYTES: usize = 64 * 1024;

/// The end of the header, empty line included.
const HEADER_END: &[u8] = b"\r\n\r\n";

/// The domains `From` names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Authors {
    /// Those that can be read, each once, [`AUTHOR_DOMAINS_MAX`] at most.
    pub(super) domains: Vec<DomainName>,
    /// Why they may not be all there is to read.
    pub(super) doubt: Option<Doubt>,
}

/// Why nobody can tell who the authors of a message are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Doubt {
    /// It names no domain that can be read, something with an `@` in it has
    /// none, or the header is too long to be read to its end.
    Unreadable,
    /// It names more than [`AUTHOR_DOMAINS_MAX`] domains.
    TooMany,
    /// There is more than one `From`.
    Repeated,
}

/// What was read of a message before any lookup.
pub(super) struct Read {
    pub(super) authors: Authors,
    /// The one author domain `mail-auth` reads, or nothing.
    pub(super) author_read: String,
    /// The name in the one `List-Id` there is.
    pub(super) list: Option<String>,
    /// The header and the hashes of the body; none when checking them would
    /// cost too much, or there is nothing to check.
    signed: Result<StreamedMessage, Unchecked>,
    /// The names of the keys of the signatures.
    pub(super) keys: Vec<String>,
    /// Those of the ARC chain.
    pub(super) chain_keys: Vec<String>,
}

/// Why no signature of a message is checked.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unchecked {
    /// It has no header.
    NoHeader,
    /// Its header would cost too much.
    TooCostly,
}

/// A DKIM signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Signature {
    pub(super) outcome: Outcome,
    /// `d=` and `s=`; none when the header could not be read.
    pub(super) domain: Option<String>,
    pub(super) selector: Option<String>,
    /// Whether it covers every `From`. One that leaves a `From` out says
    /// nothing of who the message is from.
    pub(super) covers_from: bool,
    pub(super) covers_list_id: bool,
}

impl Signature {
    /// What stands for the signatures nobody could read, or did.
    fn unread(outcome: Outcome) -> Self {
        Self {
            outcome,
            domain: None,
            selector: None,
            covers_from: false,
            covers_list_id: false,
        }
    }
}

/// An ARC chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Chain {
    pub(super) outcome: Outcome,
    /// Whether the last signature of the message covers every `From`.
    pub(super) covers_from: bool,
    /// The domains of the keys that could not be had.
    pub(super) without_key: Vec<String>,
    /// The first set comes first.
    pub(super) sets: Vec<Set>,
}

/// One set of an ARC chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Set {
    /// Who sealed it.
    pub(super) sealer: String,
    /// What it says it found; none when that cannot be read.
    pub(super) says: Option<AuthenticationResults>,
}

/// What the signatures of a message are worth.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Signed {
    pub(super) signatures: Vec<Signature>,
    pub(super) chain: Chain,
}

/// The result of a future that waits for nothing, since its resolver answers
/// at once.
fn at_once<T>(future: impl Future<Output = T>) -> Option<T> {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => Some(result),
        Poll::Pending => None,
    }
}

fn after(bytes: &[u8], what: &[u8]) -> Option<usize> {
    let at = bytes.windows(what.len()).position(|window| window == what);
    at.map(|at| at + what.len())
}

/// The header of the message of `bytes`; none when it is too long to be
/// checked.
pub(super) fn header_of(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.starts_with(b"\r\n") {
        return Some(&[]);
    }
    let start = &bytes[..bytes.len().min(AUTHENTICATED_HEADER_MAX_BYTES)];
    match after(start, HEADER_END) {
        Some(end) => Some(&start[..end]),
        None => (start.len() == bytes.len()).then_some(start),
    }
}

/// The values of the fields `name` of `header`.
fn values<'h>(header: &'h [u8], name: &str) -> impl Iterator<Item = &'h [u8]> {
    fields(header)
        .filter(move |(field, _)| field.eq_ignore_ascii_case(name.as_bytes()))
        .map(|(_, value)| value)
}

/// The domains `From` names in `header`, every one of its fields read.
pub(super) fn authors_of(header: &[u8], budget: &Budget) -> Result<Authors, Stopped> {
    let mut domains: Vec<DomainName> = Vec::new();
    let (mut is_unreadable, mut are_many) = (false, false);
    let mut from_fields = 0;
    for value in values(header, "From") {
        from_fields += 1;
        budget.step()?;
        written_address_entries(value, false, |entry, written| {
            let mailbox = match entry {
                AddressEntry::Mailbox(mailbox) => mailbox,
                // An address before a colon is what some readers show.
                AddressEntry::Group(_) => {
                    is_unreadable |= has_at_sign(written);
                    return;
                }
                AddressEntry::GroupEnd => return,
            };
            let address = mailbox.address.as_deref().unwrap_or_default();
            let domain = address.rsplit_once('@').map(|(_, domain)| domain);
            let Some(Ok(domain)) = domain.map(DomainName::parse_envelope) else {
                // `Smith, John <j@example.com>` is a name nobody quoted.
                is_unreadable |= has_at_sign(written);
                return;
            };
            if domains.contains(&domain) {
                return;
            }
            if domains.len() < AUTHOR_DOMAINS_MAX {
                domains.push(domain);
            } else {
                are_many = true;
            }
        });
    }
    let doubt = if from_fields > 1 {
        Some(Doubt::Repeated)
    } else if are_many {
        Some(Doubt::TooMany)
    } else if is_unreadable || domains.is_empty() {
        Some(Doubt::Unreadable)
    } else {
        None
    };
    Ok(Authors { domains, doubt })
}

/// The name between the angle brackets of the one `List-Id` of `header`
/// (RFC 2919), in lower case; none when it could be read as another.
pub(super) fn list_of(header: &[u8]) -> Option<String> {
    let mut ids = values(header, "List-Id");
    let (Some(value), None) = (ids.next(), ids.next()) else {
        return None;
    };
    let value = std::str::from_utf8(value.trim_ascii()).ok()?;
    let (before, id) = value.strip_suffix('>')?.split_once('<')?;
    // A bracket in a comment or a quoted text opens no name.
    let are_quotes_closed = before.matches('"').count().is_multiple_of(2);
    let is_one =
        are_quotes_closed && !before.contains(['(', '\\', '>']) && !id.contains(['<', '>']);
    is_one.then(|| id.to_ascii_lowercase())
}

/// Reads the message of `bytes`, as it was received.
pub(super) fn read(
    bytes: &[u8],
    authenticator: &MessageAuthenticator,
    known: &Known,
    budget: &Budget,
) -> Result<Read, Stopped> {
    budget.step()?;
    let header = header_of(bytes);
    // Who a message is from is read of one whose header is too long as well.
    let shown = header.unwrap_or(&bytes[..bytes.len().min(AUTHENTICATED_HEADER_MAX_BYTES)]);
    let mut read = Read {
        authors: authors_of(shown, budget)?,
        author_read: String::new(),
        list: list_of(shown),
        signed: Err(Unchecked::TooCostly),
        keys: Vec::new(),
        chain_keys: Vec::new(),
    };
    if header.is_none() {
        // Another author may stand where nobody looked.
        read.authors.doubt.get_or_insert(Doubt::Unreadable);
        return Ok(read);
    }
    let mut stream = MessageStream::new()
        .strict(false)
        .whole_body()
        .max_dkim_signatures(DKIM_SIGNATURES_MAX);
    for chunk in bytes.chunks(CHUNK_BYTES) {
        budget.step()?;
        stream.write(chunk);
    }
    let Ok(streamed) = stream.finish() else {
        read.signed = Err(Unchecked::NoHeader);
        return Ok(read);
    };
    {
        let message = streamed.message();
        let nobody = SpfOutput::new(String::new());
        let parameters = DmarcParameters::new(&message, &[], "", &nobody);
        if let Some(output) = at_once(authenticator.verify_dmarc(parameters)) {
            read.author_read = output.into_domain();
        }
        if is_too_costly(&message) {
            return Ok(read);
        }
        known.take_missing();
        at_once(authenticator.verify_dkim(&message));
        read.keys = known.take_missing();
        let chain = at_once(authenticator.verify_arc(&message));
        // It asks for the key of its last signature first, and for no other
        // when it fails already.
        read.chain_keys = known.take_missing();
        if let Some(chain) = chain.filter(|_| !read.chain_keys.is_empty()) {
            let seals = chain.chain().iter().map(|set| &set.seal.header);
            let names = seals.map(|seal| key_name(&seal.s, &seal.d));
            read.chain_keys.extend(names);
        }
    }
    read.signed = Ok(streamed);
    Ok(read)
}

/// The name of the key `selector` of `domain`, as the verifiers ask for it.
fn key_name(selector: &str, domain: &str) -> String {
    let domain = DomainName::parse_envelope(domain)
        .map_or_else(|_| domain.to_owned(), |domain| domain.to_string());
    format!("{selector}._domainkey.{domain}.")
}

/// Whether `covered`, the names a signature has, cover every field `name` of
/// `message`.
///
/// A name covers one field, the last first, and one more than there are
/// covers none (RFC 6376, section 5.4.2): one put above the others is then
/// covered by nothing. `fields` may read one the verifier does not, such as one
/// with a form feed before its colon, which no signature covers.
fn covers(message: &AuthenticatedMessage<'_>, covered: &[String], name: &str) -> bool {
    let there = values(message.raw_headers(), name).count();
    let headers = message.headers().iter();
    let seen = headers.filter(|(field, _)| is_name_of(field, name.as_bytes()));
    let seen = seen.count();
    let names = covered
        .iter()
        .filter(|covered| covered.eq_ignore_ascii_case(name));
    let names = names.count();
    seen == there && names > 0 && names >= there
}

/// Whether the names the signatures cover, each looked for among the fields
/// and among the names before it, would take too long.
fn is_too_costly(message: &AuthenticatedMessage<'_>) -> bool {
    let signatures = message.dkim_signatures().iter();
    let names = signatures.map(|signature| signature.header.h.len());
    let of_the_chain = message.arc_message_signatures().iter();
    let names = names.chain(of_the_chain.map(|signature| signature.header.h.len()));
    let fields = message.headers().len();
    let comparisons = names.fold(0_usize, |sum, names| {
        sum.saturating_add(names.saturating_mul(fields.saturating_add(names)))
    });
    comparisons > AUTHENTICATION_COMPARISONS_MAX
}

impl Read {
    /// What its signatures are worth, with the keys that are known.
    pub(super) fn verify(
        &self,
        authenticator: &MessageAuthenticator,
        known: &Known,
        budget: &Budget,
    ) -> Result<Signed, Stopped> {
        budget.step()?;
        let nothing = |outcome| Signed {
            signatures: Vec::new(),
            chain: Chain {
                outcome,
                covers_from: false,
                without_key: Vec::new(),
                sets: Vec::new(),
            },
        };
        let streamed = match &self.signed {
            Ok(streamed) => streamed,
            Err(Unchecked::NoHeader) => return Ok(nothing(Outcome::None)),
            Err(Unchecked::TooCostly) => {
                let mut refused = nothing(Outcome::PermError);
                refused
                    .signatures
                    .push(Signature::unread(Outcome::PermError));
                return Ok(refused);
            }
        };
        let message = streamed.message();
        let mut signed = nothing(Outcome::None);
        if message.has_dkim_errors() {
            signed.signatures.push(Signature::unread(Outcome::Neutral));
        }
        for output in at_once(authenticator.verify_dkim(&message)).unwrap_or_default() {
            // Those that could not be read were told once, however many.
            let Some(signature) = output.signature() else {
                continue;
            };
            signed.signatures.push(Signature {
                outcome: Outcome::from(output.result()),
                domain: Some(signature.d.to_ascii_lowercase()),
                selector: Some(signature.s.clone()),
                covers_from: covers(&message, &signature.h, "From"),
                covers_list_id: covers(&message, &signature.h, "List-Id"),
            });
        }
        budget.step()?;
        let Some(chain) = at_once(authenticator.verify_arc(&message)) else {
            return Ok(signed);
        };
        let last = chain.chain().last().map(|set| &set.signature.header);
        let seals = chain.chain().iter().map(|set| &set.seal.header);
        let keys = seals.map(|seal| (&seal.s, &seal.d));
        let keys = keys.chain(last.map(|last| (&last.s, &last.d)));
        let missing =
            keys.filter(|(selector, domain)| known.is_missing(&key_name(selector, domain)));
        signed.chain = Chain {
            outcome: match Outcome::from(chain.result()) {
                // RFC 8617 has one word for a chain that does not hold.
                Outcome::Neutral | Outcome::PermError => Outcome::Fail,
                outcome => outcome,
            },
            covers_from: last.is_some_and(|last| covers(&message, &last.h, "From")),
            without_key: missing.map(|(_, domain)| domain.clone()).collect(),
            sets: chain
                .chain()
                .iter()
                .map(|set| Set {
                    sealer: set.seal.header.d.to_ascii_lowercase(),
                    says: after(set.results.value, b";")
                        .and_then(|start| authentication_results(&set.results.value[start..])),
                })
                .collect(),
        };
        Ok(signed)
    }
}

impl From<&DkimResult> for Outcome {
    fn from(result: &DkimResult) -> Self {
        match result {
            DkimResult::Pass => Self::Pass,
            // What was signed is not what is there: RFC 6376 has no other
            // word for it than for a signature that does not verify.
            DkimResult::Neutral(
                Error::Dkim(DkimError::BodyHashMismatch) | Error::Arc(ArcError::BodyHashMismatch),
            )
            | DkimResult::Fail(_) => Self::Fail,
            DkimResult::Neutral(_) => Self::Neutral,
            DkimResult::PermError(_) => Self::PermError,
            DkimResult::TempError(_) => Self::TempError,
            DkimResult::None => Self::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_covers_the_fields_its_verifier_finds_and_no_more() {
        for name in ["From", "List-Id"] {
            for (fields, names, expected) in [
                (&["N: a"][..], 1, true),
                (&["N: a"], 0, false),
                // One more, so that none can be added.
                (&["N: a"], 2, true),
                // RFC 6376, section 3.4.2, deletes these blanks.
                (&["N : a"], 1, true),
                (&["n \t : a"], 1, true),
                (&["N: a", "N : b"], 1, false),
                (&["N : b", "N: a"], 1, false),
                (&["N : b", "N: a"], 2, true),
                // The verifier takes it for another field, and some readers do not.
                (&["N\x0c: a"], 1, false),
                (&["N: a", "N\x0c: b"], 2, false),
                (&["X: a"], 1, true),
            ] {
                let fields: Vec<String> = fields
                    .iter()
                    .map(|field| field.replace('N', name).replace('n', &name.to_lowercase()))
                    .collect();
                let text = format!("{}\r\nX-Other: c\r\n\r\nd\r\n", fields.join("\r\n"));
                let mut stream = MessageStream::new().strict(false);
                stream.write(text.as_bytes());
                let read = stream.finish().expect("a header");
                let covered = vec![name.to_lowercase(); names];
                let found = covers(&read.message(), &covered, name);
                assert_eq!(found, expected, "{text:?} under {names}");
            }
        }
    }
}
