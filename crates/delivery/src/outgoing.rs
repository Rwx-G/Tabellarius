//! What a message that leaves says about whom a User knows.

use std::collections::HashMap;
use std::fmt;

use tabellarius_mime::{Message, header_texts};
use tabellarius_pim::{AddressKey, PimOp, Recipient};

/// Declares [`OutgoingOrigin`] with the list of its values, which cannot miss
/// one.
macro_rules! outgoing_origins {
    ($($(#[$about:meta])* $origin:ident,)*) => {
        /// Who has a message sent (AD-13).
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum OutgoingOrigin {
            $($(#[$about])* $origin,)*
        }

        impl OutgoingOrigin {
            /// Every one of them.
            pub const ALL: &[Self] = &[$(Self::$origin,)*];
        }
    };
}

outgoing_origins! {
    /// A User, through a mail client or the webmail.
    UserSubmission,
    /// An application, with the credentials of a Sending identity.
    IdentitySubmission,
    /// The vacation reply of a User.
    VacationReply,
    /// The `redirect` of a Sieve script.
    SieveRedirect,
    /// The Forwarding a User set up.
    UserForwarding,
    /// An Alias with a target elsewhere.
    AliasForward,
    /// The server itself: delivery reports, DMARC and TLS reports,
    /// notifications and Activation links.
    SystemMail,
    /// The request to leave a list that a User made with one click.
    UnsubscribeRequest,
}

/// Whether the recipients of a message of `origin` are people the User chose to
/// write to, who join the Collected recipients: those of a message the User
/// submits, unless a program wrote it (`is_automatic`).
///
/// ```
/// use tabellarius_delivery::{OutgoingOrigin, adds_correspondents};
///
/// assert!(adds_correspondents(OutgoingOrigin::UserSubmission, false));
/// assert!(!adds_correspondents(OutgoingOrigin::VacationReply, true));
/// ```
pub const fn adds_correspondents(origin: OutgoingOrigin, is_automatic: bool) -> bool {
    match origin {
        OutgoingOrigin::UserSubmission => !is_automatic,
        OutgoingOrigin::IdentitySubmission
        | OutgoingOrigin::VacationReply
        | OutgoingOrigin::SieveRedirect
        | OutgoingOrigin::UserForwarding
        | OutgoingOrigin::AliasForward
        | OutgoingOrigin::SystemMail
        | OutgoingOrigin::UnsubscribeRequest => false,
    }
}

/// A message on its way out of an account.
#[derive(Clone, Copy)]
pub struct OutgoingMail<'a> {
    /// Who has it sent.
    pub origin: OutgoingOrigin,
    /// The sender of its envelope; `None` for the null reverse path.
    pub sender: Option<&'a str>,
    /// The recipients of its envelope as the User gave them, before any Alias
    /// is resolved: whom an Alias leads to is not for its senders to know.
    pub recipients: &'a [String],
    /// Its bytes, or the first of them with the whole header.
    pub bytes: &'a [u8],
    /// What it says about itself.
    pub message: &'a Message,
}

/// Shows nothing of the message.
impl fmt::Debug for OutgoingMail<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutgoingMail")
            .field("origin", &self.origin)
            .field("recipients", &self.recipients.len())
            .finish_non_exhaustive()
    }
}

impl OutgoingMail<'_> {
    /// Whether a program wrote it and not a person: it says so
    /// (`Auto-Submitted`, RFC 3834), wants no report about itself, or is one,
    /// such as the read receipt a mail client sends on its own.
    fn is_automatic(&self) -> bool {
        let says_so = header_texts(self.bytes, "Auto-Submitted")
            .iter()
            .any(|value| {
                let keyword = value.split([';', '(']).next().unwrap_or_default();
                !keyword.trim().eq_ignore_ascii_case("no")
            });
        let is_report = self.message.parts.first().is_some_and(|whole| {
            whole.media_type.eq_ignore_ascii_case("multipart")
                && whole.media_subtype.eq_ignore_ascii_case("report")
        });
        says_so || is_report || self.sender.is_none()
    }

    /// The ops that make its recipients Known correspondents of the User, for
    /// the batch of the account that commits the submission: none unless
    /// [`adds_correspondents`] says so. Each has the name `To` or `Cc` gives
    /// it. That batch [carries](tabellarius_pim::carry) the rows of their index.
    pub fn correspondents(&self) -> Vec<PimOp> {
        if !adds_correspondents(self.origin, self.is_automatic()) {
            return Vec::new();
        }
        let groups = self.message.to.iter().chain(&self.message.cc);
        let mut names = HashMap::new();
        for mailbox in groups.flat_map(|group| &group.mailboxes) {
            let key = mailbox.address.as_deref().and_then(AddressKey::of);
            if let (Some(key), Some(name)) = (key, mailbox.name.as_deref()) {
                names.entry(key).or_insert(name);
            }
        }
        let recipients = self.recipients.iter().filter_map(|address| {
            let name = AddressKey::of(address).and_then(|key| names.get(&key).copied());
            Recipient::new(address, name)
        });
        PimOp::record(recipients)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one source of Known correspondents, whatever else may be sent.
    #[test]
    fn only_what_a_user_submits_and_no_program_wrote_adds_correspondents() {
        for &origin in OutgoingOrigin::ALL {
            let is_of_the_user = origin == OutgoingOrigin::UserSubmission;
            assert_eq!(
                adds_correspondents(origin, false),
                is_of_the_user,
                "{origin:?}"
            );
            assert!(!adds_correspondents(origin, true), "{origin:?}");
        }
    }

    fn added_by(origin: OutgoingOrigin, sender: Option<&str>, mail: &str) -> Vec<PimOp> {
        let recipients = ["Alice@example.org", "bob@example.net", "c@[192.0.2.1]"];
        let mail = OutgoingMail {
            origin,
            sender,
            recipients: &recipients.map(str::to_owned),
            bytes: mail.as_bytes(),
            message: &tabellarius_mime::read(mail.as_bytes()),
        };
        mail.correspondents()
    }

    const USER: Option<&str> = Some("user01@example.com");

    fn recorded(recipients: [(&str, Option<&str>); 2]) -> Vec<PimOp> {
        PimOp::record(recipients.map(|(address, name)| Recipient::new(address, name).expect("one")))
    }

    #[test]
    fn the_recipients_of_the_envelope_are_added_with_the_names_of_the_header() {
        let mail = "To: \"Alice A.\" <alice@EXAMPLE.org>, Carol <carol@example.org>\r\n\
                    Cc: Bob <bob@example.net>\r\nAuto-Submitted: no\r\n\r\nHello\r\n";
        let added = added_by(OutgoingOrigin::UserSubmission, USER, mail);
        let expected = recorded([
            ("Alice@example.org", Some("Alice A.")),
            ("bob@example.net", Some("Bob")),
        ]);
        assert_eq!(added, expected);
        // Those the header does not name, as with `Bcc`.
        let added = added_by(OutgoingOrigin::UserSubmission, USER, "\r\nHello\r\n");
        let nameless = [("Alice@example.org", None), ("bob@example.net", None)];
        assert_eq!(added, recorded(nameless));
    }

    #[test]
    fn what_a_program_wrote_adds_nobody() {
        let submitted = |sender, mail: &str| added_by(OutgoingOrigin::UserSubmission, sender, mail);
        assert_eq!(submitted(None, "Subject: a\r\n\r\nHello\r\n"), []);
        for header in [
            "Auto-Submitted: auto-replied",
            "auto-submitted: Auto-Generated; type=x",
            "Auto-Submitted: no\r\nAuto-Submitted: auto-notified",
            "Auto-Submitted:",
            "Content-Type: multipart/report; report-type=disposition-notification; boundary=b",
            "Content-Type: Multipart/Report; boundary=b",
        ] {
            let mail = format!("{header}\r\n\r\n--b\r\n\r\nHello\r\n--b--\r\n");
            assert_eq!(submitted(USER, &mail), [], "{header}");
        }
        for header in ["Auto-Submitted: No (a person)", "Auto-Submitted: no;x=y"] {
            let mail = format!("{header}\r\n\r\nHello\r\n");
            assert_eq!(submitted(USER, &mail).len(), 1, "{header}");
        }
    }

    #[test]
    fn no_other_origin_adds_the_recipients_of_a_message() {
        for &origin in OutgoingOrigin::ALL {
            let added = added_by(origin, USER, "Subject: a\r\n\r\nHello\r\n");
            let is_of_the_user = origin == OutgoingOrigin::UserSubmission;
            assert_eq!(!added.is_empty(), is_of_the_user, "{origin:?}");
        }
    }
}
