//! Reads the credentials of `LOGIN` and `AUTHENTICATE`. The codec would leave
//! copies of them that nobody can wipe, so it never sees these commands.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use crate::scanner::Scanner;

/// What a peer signs in with. It is wiped when it is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    /// As the peer wrote it.
    pub username: Zeroizing<String>,
    /// As the peer wrote it.
    pub password: Zeroizing<String>,
}

/// Shows nothing of it.
impl fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Credential").finish_non_exhaustive()
    }
}

/// What a peer that signs in sent, when it is well formed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignInAttempt {
    /// A credential to look at.
    With(Credential),
    /// One nobody can have: it is no text, or it is to act for somebody else.
    Hopeless,
}

/// What an `AUTHENTICATE` asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Authenticate {
    /// `PLAIN`, with what its initial response holds if it has one.
    Plain(Option<SignInAttempt>),
    /// A mechanism the server does not know.
    Other,
}

/// What the arguments of a `LOGIN` say, or nothing when they are malformed.
pub(crate) fn of_login(mut arguments: Scanner<'_>) -> Option<SignInAttempt> {
    arguments.space()?;
    let username = arguments.astring()?;
    arguments.space()?;
    let password = arguments.astring()?;
    arguments.end()?;
    Some(attempt(&username, &password))
}

/// What the arguments of an `AUTHENTICATE` say, with an initial response (RFC
/// 4959) or not, or nothing when they are malformed.
pub(crate) fn of_authenticate(mut arguments: Scanner<'_>) -> Option<Authenticate> {
    arguments.space()?;
    let mechanism = arguments.atom()?;
    if !mechanism.eq_ignore_ascii_case("PLAIN") {
        return Some(Authenticate::Other);
    }
    if arguments.end().is_some() {
        return Some(Authenticate::Plain(None));
    }
    arguments.space()?;
    of_response(arguments.rest()?).map(|attempt| Authenticate::Plain(Some(attempt)))
}

/// What `response`, a message of `PLAIN` in base64 (RFC 4616), says, or
/// nothing when it is malformed.
pub(crate) fn of_response(response: &[u8]) -> Option<SignInAttempt> {
    let mut message = Zeroizing::new(vec![0; base64::decoded_len_estimate(response.len())]);
    let length = STANDARD.decode_slice(response, &mut message).ok()?;
    let mut parts = message[..length].split(|&byte| byte == 0);
    let (acts_for, username, password) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    Some(if acts_for.is_empty() || acts_for == username {
        attempt(username, password)
    } else {
        SignInAttempt::Hopeless
    })
}

fn attempt(username: &[u8], password: &[u8]) -> SignInAttempt {
    let text = |bytes| {
        let text = std::str::from_utf8(bytes).ok()?;
        Some(Zeroizing::new(text.to_owned()))
    };
    match (text(username), text(password)) {
        (Some(username), Some(password)) => SignInAttempt::With(Credential { username, password }),
        _ => SignInAttempt::Hopeless,
    }
}
