//! What a client that submits is answered, beside what any peer is.

use std::time::Duration;

use tabellarius_mime::InvalidHeader;
use tabellarius_queue::{NoPlaces, SuppressedBy};
use tabellarius_types::utc::Utc;

use crate::reply::{Reply, fixed};

pub(super) const SIGNED_IN: Reply = fixed(235, 7, 0, "Signed in");

pub(super) const ACCESS_ENDED: Reply = fixed(421, 7, 0, "This access is over; sign in again");
pub(super) const TOO_MANY_FAILED: Reply = fixed(421, 7, 0, "Too many failed sign-ins");

pub(super) const SENDING_IS_OFF: Reply = fixed(
    451,
    3,
    2,
    "No mail leaves for other servers now; try again later",
);
pub(super) const CANNOT_SIGN_IN_NOW: Reply = fixed(454, 7, 0, "Nobody can sign in now");
pub(super) const TOO_MANY_SESSIONS: Reply = fixed(
    454,
    7,
    0,
    "Too many sessions of this identity; close one first",
);

pub(super) const CREDENTIALS_NOT_BASE64: Reply = fixed(501, 5, 2, "Credentials that are no base64");
pub(super) const SIGN_IN_GIVEN_UP: Reply = fixed(501, 7, 0, "Sign-in given up");
pub(super) const OTHER_MECHANISM: Reply =
    fixed(504, 5, 4, "A mechanism this server does not offer");
pub(super) const SIGN_IN_FIRST: Reply = fixed(530, 7, 0, "Sign in first");
pub(super) const START_TLS_FIRST: Reply = fixed(530, 7, 0, "Start TLS first");
pub(super) const WRONG_CREDENTIALS: Reply = fixed(535, 7, 8, "Wrong credentials");
pub(super) const TLS_FOR_CREDENTIALS: Reply = fixed(
    538,
    7,
    11,
    "Start TLS first: no credentials are taken without",
);

pub(super) const NULL_SENDER: Reply = fixed(
    550,
    7,
    1,
    "A Sending identity does not send with an empty sender",
);
pub(super) const SENDER_NOT_ALLOWED: Reply = fixed(
    550,
    7,
    1,
    "This identity may not send as the sender in MAIL",
);
pub(super) const FROM_NOT_ALLOWED: Reply = fixed(
    550,
    7,
    1,
    "This identity may not send as the author in From",
);
pub(super) const NO_DOMAIN: Reply =
    fixed(550, 1, 2, "The recipient has no domain mail can be sent to");
/// Temporary, since one reply is for all the recipients: the client would give
/// up those that are here too. When it comes again, `RCPT` refuses the one.
pub(super) const RECIPIENT_GONE: Reply = fixed(
    451,
    1,
    1,
    "A recipient of the message is not here any more; send it again",
);
pub(super) const HEADER_TOO_LONG: Reply = fixed(552, 3, 4, "The header of the message is too long");

impl Reply {
    /// Asks a client that signs in for more: nothing for `PLAIN`, and for
    /// `LOGIN` what it expects, in base64.
    pub(super) const fn challenge(text: &'static str) -> Self {
        Self {
            code: 334,
            enhanced: None,
            text: std::borrow::Cow::Borrowed(text),
        }
    }

    /// A sign-in was not looked at, and may be again after `wait`.
    pub(super) fn sign_in_limited(wait: Duration) -> Self {
        let seconds = wait.as_millis().div_ceil(1000).max(1);
        Self {
            text: format!("Too many sign-ins; try again in {seconds} seconds").into(),
            ..CANNOT_SIGN_IN_NOW
        }
    }

    /// One recipient more than `limit`, which are as many as a message of this
    /// identity may have.
    pub(super) fn past_the_message(limit: u32) -> Self {
        Self {
            text: format!(
                "This identity has {limit} recipients in a message at most; send it again for this one"
            )
            .into(),
            ..Self::TOO_MANY_RECIPIENTS
        }
    }

    /// The Suppression list of the identity has the recipient. Who submits may
    /// know why and for how long: it is their list.
    pub(super) fn suppressed(by: SuppressedBy) -> Self {
        let until = by
            .expires_at_unix_ms
            .map(|at| format!(" until {}", Utc(at)));
        Self {
            code: 550,
            enhanced: Some((7, 1)),
            text: format!(
                "The Suppression list of this identity has this recipient ({}){}",
                by.cause,
                until.unwrap_or_default()
            )
            .into(),
        }
    }

    /// The identity has not as many places as the message has recipients.
    pub(super) fn no_places(none: NoPlaces) -> Self {
        let period = none.period().name();
        match none {
            NoPlaces::Ever(_) => Self {
                code: 554,
                enhanced: Some((5, 3)),
                text: format!(
                    "The message has more recipients than this identity may write to in a {period}"
                )
                .into(),
            },
            NoPlaces::Now(_) => Self {
                code: 451,
                enhanced: Some((7, 1)),
                text: format!(
                    "This identity has written to as many recipients as it may in a {period}; try again later"
                )
                .into(),
            },
        }
    }

    /// The header of the message cannot be sent.
    pub(super) fn invalid_header(why: InvalidHeader) -> Self {
        Self {
            code: 554,
            enhanced: Some((6, 0)),
            text: format!("The message cannot be sent: {why}").into(),
        }
    }
}
