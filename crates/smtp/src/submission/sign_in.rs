//! Reads what a client signs in with: `PLAIN` (RFC 4616), and `LOGIN`, which
//! has no document and is all that some clients know.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use smtp_proto_tab::{AUTH_LOGIN, AUTH_PLAIN, ClientResponse};
use tabellarius_types::limits::{PASSWORD_TEXT_MAX_BYTES, SUBMISSION_LOGIN_MAX_BYTES};
use zeroize::Zeroizing;

use super::reply;
use super::server::SubmissionCredential;
use crate::reply::Reply;

/// The mechanisms offered.
pub(super) const MECHANISMS: u64 = AUTH_PLAIN | AUTH_LOGIN;

/// What `LOGIN` asks for, as every server writes it: some clients read it.
const USERNAME: &str = "VXNlcm5hbWU6";
const PASSWORD: &str = "UGFzc3dvcmQ6";

/// The longest line of a client that signs in, its CRLF included: `PLAIN` with
/// its initial response, in which the client names itself twice.
pub(super) const LONGEST_LINE: usize = {
    let plain = 2 * (SUBMISSION_LOGIN_MAX_BYTES + 1) + PASSWORD_TEXT_MAX_BYTES;
    "AUTH PLAIN ".len() + plain.div_ceil(3) * 4 + "\r\n".len()
};

/// What the client was asked for.
pub(super) enum Asked {
    Plain,
    Username,
    Password { username: Zeroizing<Vec<u8>> },
}

/// What follows an `AUTH` or an answer to it.
pub(super) enum Step {
    /// The client is asked for more.
    Ask(Asked),
    /// It said all there is to say.
    Done(SubmissionCredential),
    /// It said what nobody has as a credential: it is no text, or it is to act
    /// for somebody else.
    Hopeless,
    /// The sign-in ends here.
    Refused(Reply),
}

impl Asked {
    pub(super) const fn challenge(&self) -> Reply {
        Reply::challenge(match self {
            Self::Plain => "",
            Self::Username => USERNAME,
            Self::Password { .. } => PASSWORD,
        })
    }

    /// Takes the answer of the client, which gives up with `*` (RFC 4954,
    /// section 4).
    pub(super) fn answered(self, response: &ClientResponse) -> Step {
        if response.as_bytes() == b"*" {
            return Step::Refused(reply::SIGN_IN_GIVEN_UP);
        }
        self.said(response.as_bytes())
    }

    fn said(self, response: &[u8]) -> Step {
        let Some(said) = decoded(response) else {
            return Step::Refused(reply::CREDENTIALS_NOT_BASE64);
        };
        match self {
            Self::Plain => of_plain(&said),
            Self::Username => Step::Ask(Self::Password { username: said }),
            Self::Password { username } => credential(&username, &said),
        }
    }
}

/// Starts a sign-in through `mechanism`, one bit at most. The initial response
/// of `LOGIN` is the name.
pub(super) fn start(mechanism: u64, initial_response: Option<&ClientResponse>) -> Step {
    let asked = match mechanism {
        AUTH_PLAIN => Asked::Plain,
        AUTH_LOGIN => Asked::Username,
        _ => return Step::Refused(reply::OTHER_MECHANISM),
    };
    match initial_response.map(ClientResponse::as_bytes) {
        None => Step::Ask(asked),
        // An empty one, where nothing stands for none (RFC 4954, section 4).
        Some(b"=") => asked.said(b""),
        Some(response) => asked.said(response),
    }
}

fn decoded(response: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    // With all the room it may need: a vector that grows leaves a copy behind.
    let mut said = Zeroizing::new(Vec::with_capacity(response.len()));
    STANDARD.decode_vec(response, &mut said).ok()?;
    Some(said)
}

fn of_plain(said: &[u8]) -> Step {
    let mut parts = said.split(|byte| *byte == 0);
    let parts = [parts.next(), parts.next(), parts.next(), parts.next()];
    match parts {
        [Some(acts_for), Some(username), Some(password), None]
            if acts_for.is_empty() || acts_for == username =>
        {
            credential(username, password)
        }
        _ => Step::Hopeless,
    }
}

fn credential(username: &[u8], password: &[u8]) -> Step {
    let text = |bytes: &[u8]| {
        let text = std::str::from_utf8(bytes).ok()?;
        Some(Zeroizing::new(text.to_owned()))
    };
    match (text(username), text(password)) {
        (Some(login), Some(secret)) => Step::Done(SubmissionCredential { login, secret }),
        _ => Step::Hopeless,
    }
}

#[cfg(test)]
mod tests {
    use smtp_proto_tab::Request;
    use smtp_proto_tab::request::receiver::RequestReceiver;

    use super::*;

    #[test]
    fn what_login_asks_for_reads_as_every_server_has_it() {
        for (challenge, text) in [(USERNAME, "Username:"), (PASSWORD, "Password:")] {
            assert_eq!(STANDARD.encode(text), challenge);
        }
    }

    #[test]
    fn the_longest_credentials_fit_a_line_and_no_longer_line_does() {
        let (login, secret) = (
            "l".repeat(SUBMISSION_LOGIN_MAX_BYTES),
            "s".repeat(PASSWORD_TEXT_MAX_BYTES),
        );
        let response = STANDARD.encode(format!("{login}\0{login}\0{secret}"));
        let mut receiver = RequestReceiver::with_credentials(512, LONGEST_LINE);
        let line = format!("AUTH PLAIN {response}\r\n");
        assert_eq!(line.len(), LONGEST_LINE);
        let request = receiver.ingest(&mut line.as_bytes().iter());
        let Ok(Request::Auth {
            mechanism,
            initial_response,
        }) = request
        else {
            panic!("not read");
        };
        let Step::Done(read) = start(mechanism, initial_response.as_ref()) else {
            panic!("refused");
        };
        assert!(*read.login == login && *read.secret == secret);
        let longer = format!("AUTH PLAIN {response}=\r\n");
        let refused = receiver.ingest(&mut longer.as_bytes().iter());
        assert!(refused.is_err());
    }
}
