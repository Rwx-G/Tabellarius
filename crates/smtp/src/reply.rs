//! What the server answers.

use std::borrow::Cow;
use std::io;

use smtp_proto_tab::Response;
use tabellarius_spam::{DangerousFile, HardSignal, RefusalReason};
use tabellarius_types::egress::reputation::Service;

/// The longest line of a reply a client has to take, its CRLF included
/// (RFC 5321, section 4.5.3.1.5).
const LONGEST_LINE: usize = 512;
/// The most the codes and the line end around the text of a reply take.
const AROUND_TEXT: usize = "555 5.999.999 \r\n".len();

/// A reply of one line. Nothing the peer said is in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reply {
    pub(crate) code: u16,
    /// Subject and detail of the enhanced status code (RFC 3463), whose
    /// class is that of the reply; none in a greeting and where the server
    /// asks for more (RFC 2034, section 4).
    pub(crate) enhanced: Option<(u16, u16)>,
    pub(crate) text: Cow<'static, str>,
}

/// A reply known in advance.
pub(crate) const fn fixed(code: u16, subject: u16, detail: u16, text: &'static str) -> Reply {
    assert!(matches!(code / 100, 2 | 4 | 5), "a class of enhanced codes");
    assert!(
        text.len() + AROUND_TEXT <= LONGEST_LINE,
        "a line too long for some clients"
    );
    Reply {
        code,
        enhanced: Some((subject, detail)),
        text: Cow::Borrowed(text),
    }
}

impl Reply {
    pub(crate) const RESET: Self = fixed(250, 2, 0, "Nothing left of the message");
    pub(crate) const NOTHING_DONE: Self = fixed(250, 0, 0, "Still here");
    pub(crate) const SENDER_TAKEN: Self = fixed(250, 1, 0, "Sender taken");
    pub(crate) const RECIPIENT_TAKEN: Self = fixed(250, 1, 5, "Recipient taken");
    pub(crate) const CHUNK_TAKEN: Self = fixed(250, 0, 0, "Chunk taken");
    pub(crate) const CLIENT_NOTED: Self = fixed(250, 0, 0, "Client noted");
    pub(crate) const START_TLS: Self = fixed(220, 0, 0, "Start the TLS handshake");
    pub(crate) const GOODBYE: Self = fixed(221, 0, 0, "Goodbye");
    pub(crate) const SEND_MESSAGE: Self = Self {
        code: 354,
        enhanced: None,
        text: Cow::Borrowed("Send the message, then a line with a dot alone"),
    };
    /// The same for every address, one of this server or not.
    pub(crate) const NOT_VERIFIED: Self = fixed(
        252,
        5,
        0,
        "Addresses are not verified here; send the message to know",
    );

    pub(crate) const STOPPING: Self = fixed(421, 3, 2, "The server stops; come back later");
    pub(crate) const BROKEN: Self =
        fixed(421, 3, 0, "Something failed here; send the message again");
    pub(crate) const TIMED_OUT: Self = fixed(421, 4, 2, "No whole command or message in time");
    pub(crate) const TOO_MANY_COMMANDS: Self =
        fixed(421, 7, 0, "Too many commands without a message");
    pub(crate) const TOO_MANY_REFUSED: Self = fixed(421, 7, 0, "Too many recipients refused");
    pub(crate) const NOT_NOW: Self = fixed(451, 3, 0, "The message cannot be stored now");
    pub(crate) const DEFERRED: Self = fixed(451, 7, 1, "Send the message again in a few minutes");
    pub(crate) const RECIPIENT_NOT_NOW: Self =
        fixed(451, 3, 0, "This recipient cannot be served now");
    pub(crate) const NO_RECIPIENT_NOW: Self = fixed(451, 3, 0, "No recipient can be served now");
    pub(crate) const DISK_FULL: Self = fixed(452, 3, 1, "No space left to receive the message");
    pub(crate) const TOO_MANY_RECIPIENTS: Self =
        fixed(452, 5, 3, "Send the message again for this recipient");

    pub(crate) const NO_TLS_NOW: Self = fixed(454, 7, 0, "TLS is not available now");

    pub(crate) const UNREADABLE_LINE: Self =
        fixed(500, 5, 2, "A bare CR, a bare LF or a NUL in the line");
    pub(crate) const LINE_TOO_LONG: Self = fixed(500, 5, 2, "Line too long");
    pub(crate) const CREDENTIALS_TOO_LONG: Self = fixed(500, 5, 6, "Credentials too long");
    pub(crate) const INVALID_CHARACTER: Self = fixed(500, 5, 2, "Invalid character in the line");
    pub(crate) const UNKNOWN: Self = fixed(500, 5, 1, "Unknown command");
    pub(crate) const INVALID_SENDER: Self = fixed(501, 1, 7, "Invalid sender address");
    pub(crate) const INVALID_RECIPIENT: Self = fixed(501, 1, 3, "Invalid recipient address");
    pub(crate) const INVALID_ARGUMENT: Self = fixed(501, 5, 4, "Invalid argument");
    pub(crate) const INVALID_CHUNK: Self = fixed(501, 5, 4, "Invalid BDAT command");
    pub(crate) const NOT_IMPLEMENTED: Self = fixed(502, 5, 1, "Command not implemented");
    pub(crate) const OUT_OF_ORDER: Self = fixed(503, 5, 1, "Command out of order");
    pub(crate) const PARAMETER_NOT_OFFERED: Self =
        fixed(555, 5, 4, "A parameter this server does not offer");

    pub(crate) const NO_RELAY: Self = fixed(550, 7, 1, "No mail is relayed here");
    pub(crate) const NO_COPY: Self = fixed(
        550,
        7,
        1,
        "No copy for the Shadow mode is taken from here now",
    );
    pub(crate) const NO_SUCH_RECIPIENT: Self = fixed(550, 1, 1, "No such address here");
    pub(crate) const RECIPIENT_CLOSED: Self =
        fixed(550, 2, 1, "This mailbox does not take mail any more");
    pub(crate) const SENDER_NEEDS_SMTPUTF8: Self =
        fixed(550, 6, 7, "This sender address needs SMTPUTF8");
    pub(crate) const RECIPIENT_NEEDS_SMTPUTF8: Self =
        fixed(553, 6, 7, "This recipient address needs SMTPUTF8");
    pub(crate) const TOO_LARGE: Self = fixed(552, 3, 4, "Message too large");
    pub(crate) const NO_RECIPIENT_LEFT: Self = fixed(554, 5, 1, "No recipient was taken");
    pub(crate) const LOOP: Self = fixed(554, 4, 6, "Too many hops: the message goes in circles");
    pub(crate) const MALFORMED_MESSAGE: Self =
        fixed(554, 6, 0, "The message has a bare CR or a bare LF");
    pub(crate) const TEXT_LINE_TOO_LONG: Self = fixed(554, 6, 0, "The message has a line too long");
    pub(crate) const BYTES_BEFORE_TLS: Self = fixed(554, 5, 1, "Wait for the reply to STARTTLS");

    /// The spam filter refuses the message for `reason`. The peer may be who
    /// wrote it, to try what goes through: no score is told, nor any signal.
    pub(crate) const fn rejected(reason: RefusalReason) -> Self {
        let text = match reason {
            RefusalReason::ScoreTooHigh => "The message looks like spam",
            RefusalReason::Hard(HardSignal::DmarcReject) => {
                "The domain in From asks to refuse this message (DMARC)"
            }
            RefusalReason::Hard(HardSignal::HighConfidenceListing) => {
                "The sending address is on a blocklist"
            }
            RefusalReason::Hard(HardSignal::MaliciousHash) => {
                "An attachment is known to be malicious"
            }
            RefusalReason::Hard(HardSignal::ForbiddenAttachment) => {
                "An attachment is of a kind not taken here"
            }
        };
        fixed(550, 7, 1, text)
    }

    /// The client is on the list of `service`: it is told which, and where to ask
    /// to be taken off it. The name of its zone may hold a key, and is not said.
    pub(crate) fn listed(service: &Service) -> Self {
        let (name, removal) = (service.name(), service.removal);
        Self {
            code: 550,
            enhanced: Some((7, 1)),
            text: format!("The sending address is on the blocklist {name}: {removal}").into(),
        }
    }

    /// The spam filter refuses the message for `file`, which has the end of a
    /// name from a table of the server and nothing else the peer said.
    pub(crate) fn rejected_for(file: DangerousFile) -> Self {
        let reason = RefusalReason::Hard(HardSignal::ForbiddenAttachment);
        let rejected = Self::rejected(reason);
        Self {
            text: format!("{}: {file}", rejected.text).into(),
            ..rejected
        }
    }

    /// The first words of the server `mail_host`.
    pub(crate) fn greeting(mail_host: &str) -> Self {
        Self {
            code: 220,
            enhanced: None,
            text: format!("{mail_host} ESMTP").into(),
        }
    }

    /// To `HELO`, which offers nothing.
    pub(crate) fn hello(mail_host: &str) -> Self {
        Self {
            code: 250,
            enhanced: None,
            text: mail_host.to_owned().into(),
        }
    }

    /// The message `id` is on stable storage.
    pub(crate) fn stored(id: &str) -> Self {
        Self {
            code: 250,
            enhanced: Some((0, 0)),
            text: format!("Message {id} stored").into(),
        }
    }

    /// Nobody has to send the message `id` again, and nothing of it is stored.
    pub(crate) fn taken(id: &str) -> Self {
        Self {
            code: 250,
            enhanced: Some((0, 0)),
            text: format!("Message {id} taken").into(),
        }
    }

    /// The copy `id` was judged.
    pub(crate) fn judged(id: &str) -> Self {
        Self {
            code: 250,
            enhanced: Some((0, 0)),
            text: format!("Copy {id} judged, and not delivered").into(),
        }
    }

    pub(crate) fn write(&self, output: &mut Vec<u8>) -> io::Result<()> {
        let esc = self.enhanced.map_or([0; 3], |(subject, detail)| {
            [self.code / 100, subject, detail]
        });
        let response = Response {
            code: self.code,
            esc,
            message: &self.text,
        };
        response.write(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reply_about_any_list_fits_on_a_line() {
        for service in Service::CATALOG {
            let mut line = Vec::new();
            let reply = Reply::listed(service);
            reply.write(&mut line).expect("written");
            let line = String::from_utf8(line).expect("text");
            assert!(line.len() <= LONGEST_LINE, "{line}");
            assert!(line.starts_with("550 5.7.1 ") && line.ends_with("\r\n"));
            assert!(
                line.trim_end()
                    .bytes()
                    .all(|byte| (b' '..=b'~').contains(&byte))
            );
            assert!(!service.removal.is_empty(), "{line}");
        }
    }
}
