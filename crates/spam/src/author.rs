//! Who a message says it is from, and what proves it.

use std::fmt;

use serde::{Deserialize, Serialize};
use tabellarius_mime::{Header, Limit, Message};
use tabellarius_types::host::DomainName;

/// The one author of a message, as its `From` names it. Nothing proves it but
/// an [`AuthorProof`].
#[derive(Clone, PartialEq, Eq)]
pub struct Author<'m> {
    /// The address, as it is written.
    pub address: &'m str,
    /// The name beside it, which may be that of anybody.
    pub name: Option<&'m str>,
    /// The domain of the address.
    pub domain: DomainName,
}

/// Shows nothing of the message.
impl fmt::Debug for Author<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Author").finish_non_exhaustive()
    }
}

/// The author of `message`: the one mailbox of its one `From`.
///
/// There is none when it is open to doubt: several mailboxes, a second `From`,
/// a header that was not read to its end, an address that is not valid or
/// whose domain is no name of the DNS. No other header counts, nor does the
/// envelope: `Sender` and `Reply-To` name who they want.
///
/// ```
/// let mail = b"From: Alice <alice@Example.org>\nReply-To: bob@example.net\n\n";
/// let message = tabellarius_mime::read(mail);
/// let author = tabellarius_spam::author(&message).expect("one");
/// assert_eq!(author.address, "alice@Example.org");
/// assert_eq!(author.domain.as_str(), "example.org");
/// ```
pub fn author(message: &Message) -> Option<Author<'_>> {
    let is_doubtful = message.repeated.contains(&Header::From)
        || message.stopped_by.contains(&Limit::HeaderFields);
    if is_doubtful {
        return None;
    }
    let mut mailboxes = message.from.iter().flat_map(|group| &group.mailboxes);
    let (Some(mailbox), None) = (mailboxes.next(), mailboxes.next()) else {
        return None;
    };
    let address = mailbox.address.as_deref()?;
    let (_, domain) = address.rsplit_once('@')?;
    Some(Author {
        address,
        name: mailbox.name.as_deref(),
        domain: DomainName::parse_envelope(domain).ok()?,
    })
}

/// What passed for a domain that aligns with the one of the author.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlignedBy {
    /// SPF alone.
    Spf,
    /// A DKIM signature alone.
    Dkim,
    /// Both.
    SpfAndDkim,
}

/// Whether authentication proves the [`author`] of a message, or rather the
/// domain of its address.
///
/// The order of the values is their encoding in the records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthorProof {
    /// Nobody can tell: nothing passed, and what could have was not evaluated.
    /// Its lookup got no answer, or a Trusted relay did not name the original
    /// client, whom SPF is about. It is also what no layer spoke of.
    #[default]
    Undetermined,
    /// It does not. A forwarder that is trusted to say so changes nothing.
    NotAligned,
    /// It does.
    Aligned(AlignedBy),
}

impl AuthorProof {
    /// The proof when SPF passed for an aligned domain, if `spf`, and a DKIM
    /// signature did, if `dkim`; none when neither did.
    ///
    /// ```
    /// use tabellarius_spam::{AlignedBy, AuthorProof};
    ///
    /// let proof = AuthorProof::aligned(false, true);
    /// assert_eq!(proof, Some(AuthorProof::Aligned(AlignedBy::Dkim)));
    /// assert_eq!(AuthorProof::aligned(false, false), None);
    /// ```
    pub const fn aligned(spf: bool, dkim: bool) -> Option<Self> {
        match (spf, dkim) {
            (true, true) => Some(Self::Aligned(AlignedBy::SpfAndDkim)),
            (true, false) => Some(Self::Aligned(AlignedBy::Spf)),
            (false, true) => Some(Self::Aligned(AlignedBy::Dkim)),
            (false, false) => None,
        }
    }

    /// Whether the author is proved.
    pub const fn is_aligned(self) -> bool {
        matches!(self, Self::Aligned(_))
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_store::encode_payload;
    use tabellarius_types::limits::MIME_HEADER_FIELDS_MAX;

    use super::*;

    fn author_of(header: &str) -> Option<(String, Option<String>, String)> {
        let message = tabellarius_mime::read(format!("{header}\n\ntext\n").as_bytes());
        author(&message).map(|author| {
            (
                author.address.to_owned(),
                author.name.map(str::to_owned),
                author.domain.to_string(),
            )
        })
    }

    #[test]
    fn the_author_is_the_one_mailbox_of_from() {
        for (header, address, name, domain) in [
            ("From: a@example.org", "a@example.org", None, "example.org"),
            (
                "From: \"bob@example.net\" <a@EXAMPLE.org>",
                "a@EXAMPLE.org",
                Some("bob@example.net"),
                "example.org",
            ),
            (
                "From: a@b\u{fc}cher.example",
                "a@b\u{fc}cher.example",
                None,
                "xn--bcher-kva.example",
            ),
            (
                "Sender: s@example.net\nReply-To: r@example.net\nFrom: a@example.org",
                "a@example.org",
                None,
                "example.org",
            ),
        ] {
            let expected = (
                address.to_owned(),
                name.map(str::to_owned),
                domain.to_owned(),
            );
            assert_eq!(author_of(header), Some(expected), "{header}");
        }
    }

    #[test]
    fn a_doubtful_from_names_no_author() {
        for header in [
            "Sender: s@example.net\nReply-To: r@example.net",
            "From:",
            "From: a@example.org, b@example.net",
            "From: a@example.org, a@example.org",
            "From: a@example.org, somebody",
            "From: a@example.org\nFrom: a@example.org",
            "From: Alice",
            "From: a@example.org.",
            "From: a@localhost",
            "From: a@[192.0.2.1]",
            "From: a@xn--a.example",
        ] {
            assert_eq!(author_of(header), None, "{header}");
        }
    }

    /// Another `From` may stand where nobody read.
    #[test]
    fn a_header_that_is_not_read_to_its_end_names_no_author() {
        let fields = |count| format!("From: a@example.org{}", "\nX-A: b".repeat(count));
        assert!(author_of(&fields(1)).is_some());
        let message = tabellarius_mime::read(fields(MIME_HEADER_FIELDS_MAX).as_bytes());
        assert!(!message.from.is_empty() && message.stopped_by.contains(&Limit::HeaderFields));
        assert_eq!(author(&message), None);
    }

    #[test]
    fn no_debug_form_shows_the_author() {
        let message = tabellarius_mime::read(b"From: Alice <a@example.org>\n\n");
        let shown = format!("{:?}", author(&message).expect("one"));
        assert!(!shown.contains("Alice") && !shown.contains("example"));
    }

    /// The records keep these bytes.
    #[test]
    fn each_proof_keeps_its_bytes() {
        for (proof, bytes) in [
            (AuthorProof::Undetermined, &[0][..]),
            (AuthorProof::NotAligned, &[1]),
            (AuthorProof::Aligned(AlignedBy::Spf), &[2, 0]),
            (AuthorProof::Aligned(AlignedBy::Dkim), &[2, 1]),
            (AuthorProof::Aligned(AlignedBy::SpfAndDkim), &[2, 2]),
        ] {
            assert_eq!(encode_payload(&proof).expect("encoded"), bytes);
        }
    }
}
