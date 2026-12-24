//! What a command asks for.

use imap_codec::CommandCodec;
use imap_codec::decode::Decoder;
use imap_types::IntoStatic;
use imap_types::command::CommandBody;
use tabellarius_types::limits::{IMAP_ENABLE_NAMES_MAX, IMAP_ID_FIELDS_MAX};

use crate::capability::Stage;
use crate::credential::{Authenticate, SignInAttempt, of_authenticate, of_login};
use crate::mail_command::MailCommand;
use crate::scanner::{Head, Scanner};

/// A command received whole.
#[derive(Debug, PartialEq, Eq)]
pub struct Command {
    /// What its answer starts with.
    pub tag: String,
    /// What it asks for.
    pub asked: Asked,
}

/// What a command asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Asked {
    /// `LOGIN` or `AUTHENTICATE` where nobody can sign in. Nothing more of it
    /// is read, a password sent all the same included.
    SignInOutOfPlace,
    /// `LOGIN`, unless it is malformed.
    Login(Option<SignInAttempt>),
    /// `AUTHENTICATE`, unless it is malformed.
    Authenticate(Option<Authenticate>),
    /// `ID` or `ENABLE` with more fields or names than are taken, which the
    /// codec does not see: it makes something of each.
    TooMany,
    /// A command on Mailboxes, unless it is malformed.
    Mail(Option<Box<MailCommand>>),
    /// Another command the server knows, as the codec reads it, unless it is
    /// malformed. It may be one the session does not let.
    Other(Option<Box<CommandBody<'static>>>),
    /// A command the server does not know.
    Unknown,
}

/// The commands the codec reads: those that hold no credential and name no
/// Mailbox, among the ones the server knows.
const READ_BY_THE_CODEC: [&str; 8] = [
    "CAPABILITY",
    "NOOP",
    "LOGOUT",
    "STARTTLS",
    "ID",
    "ENABLE",
    "NAMESPACE",
    "IDLE",
];

impl Command {
    /// Reads `bytes`, a command the receiver gave at `stage`. Nothing when no
    /// answer can name it, for want of a tag.
    pub fn read(bytes: &[u8], stage: Stage) -> Option<Self> {
        let head = Scanner::new(bytes).head()?;
        Some(Self {
            tag: head.tag.to_owned(),
            asked: Self::asked(&head, bytes, stage),
        })
    }

    fn asked(head: &Head<'_>, bytes: &[u8], stage: Stage) -> Asked {
        let is_login = head.is("LOGIN");
        if (is_login || head.is("AUTHENTICATE")) && stage != Stage::Encrypted {
            Asked::SignInOutOfPlace
        } else if is_login {
            Asked::Login(of_login(head.arguments))
        } else if head.is("AUTHENTICATE") {
            Asked::Authenticate(of_authenticate(head.arguments))
        } else if head.is("ID") && head.arguments.has_more_values_than(2 * IMAP_ID_FIELDS_MAX)
            || head.is("ENABLE") && head.arguments.has_more_values_than(IMAP_ENABLE_NAMES_MAX)
        {
            Asked::TooMany
        } else if MailCommand::is_named(head) {
            Asked::Mail(MailCommand::read(head).map(Box::new))
        } else if READ_BY_THE_CODEC.iter().any(|name| head.is(name)) {
            let read = CommandCodec::new().decode(bytes).ok();
            let whole = read.filter(|(rest, _)| rest.is_empty());
            Asked::Other(whole.map(|(_, command)| Box::new(command.into_static().body)))
        } else {
            Asked::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(command: &str, stage: Stage) -> Asked {
        let read = Command::read(command.as_bytes(), stage);
        read.expect("it has a tag").asked
    }

    #[test]
    fn a_credential_is_read_where_it_can_be_used_alone() {
        for command in [
            "a LOGIN user01 x\r\n",
            "a login {6+}\r\nuser01 x\r\n",
            "a AUTHENTICATE PLAIN AHgAeA==\r\n",
            "a LOGIN\r\n",
        ] {
            for stage in Stage::ALL {
                let is_read = asked(command, stage) != Asked::SignInOutOfPlace;
                assert_eq!(is_read, stage == Stage::Encrypted, "{command}: {stage:?}");
            }
        }
    }

    /// What the codec makes of the shortest fields takes many times the bytes
    /// they came in.
    #[test]
    fn the_codec_sees_no_more_fields_than_are_taken() {
        let fields = |field: &str, count| format!("a ID ({})\r\n", vec![field; count].join(" "));
        let names = |count| format!("a ENABLE {}\r\n", vec!["x"; count].join(" "));
        for field in [
            "\"\" \"\"",
            "\"a\" NIL",
            "\"\\\"\\\\\" \"( \"",
            "{3+}\r\n \"  {0}\r\n",
        ] {
            let taken = asked(&fields(field, IMAP_ID_FIELDS_MAX), Stage::Plaintext);
            assert!(matches!(taken, Asked::Other(Some(_))), "{field}: {taken:?}");
            let refused = asked(&fields(field, IMAP_ID_FIELDS_MAX + 1), Stage::Plaintext);
            assert_eq!(refused, Asked::TooMany, "{field}");
        }
        let taken = asked(&names(IMAP_ENABLE_NAMES_MAX), Stage::SignedIn);
        assert!(matches!(taken, Asked::Other(Some(_))), "{taken:?}");
        let refused = asked(&names(IMAP_ENABLE_NAMES_MAX + 1), Stage::SignedIn);
        assert_eq!(refused, Asked::TooMany);
    }
}
