/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Changed for Tabellarius: no `unsafe` code; the optional `serde` and `rkyv`
 * derives are gone; errors of framing, of characters, of a chunk size and of
 * a repeated parameter; the type of `ORCPT` and the parameter of `VRFY` and
 * `EXPN` are kept; an enhanced code holds three digits in each part;
 * `XCLIENT` and `XFORWARD`; `IntoString` is internal; the response of a
 * client that signs in is wiped and never shown.
 */

#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use std::borrow::Cow;
use std::fmt::{self, Display};
use std::net::IpAddr;

use zeroize::Zeroizing;

pub mod request;
pub mod response;
mod tokens;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request<T> {
    /// The name is the rest of the line as the client sent it, unchecked:
    /// some devices send one with spaces in it.
    /// [`is_domain_or_literal`](request::is_domain_or_literal) says whether
    /// it is one RFC 5321 allows. The same holds for `Lhlo` and `Helo`.
    Ehlo {
        host: T,
    },
    Lhlo {
        host: T,
    },
    Helo {
        host: T,
    },
    Mail {
        from: MailFrom<T>,
    },
    Rcpt {
        to: RcptTo<T>,
    },
    Bdat {
        chunk_size: usize,
        is_last: bool,
    },
    /// The bit of the mechanism, 0 for one without any.
    Auth {
        mechanism: u64,
        initial_response: Option<ClientResponse>,
    },
    Noop {
        value: T,
    },
    Vrfy {
        value: T,
        /// The client takes a reply in UTF-8 (RFC 6531, section 3.1).
        smtp_utf8: bool,
    },
    Expn {
        value: T,
        /// As that of `Vrfy`.
        smtp_utf8: bool,
    },
    Help {
        value: T,
    },
    Etrn {
        name: T,
    },
    Atrn {
        domains: Vec<T>,
    },
    Burl {
        uri: T,
        is_last: bool,
    },
    /// The client a relay speaks for from now on, or why the command is
    /// refused: whoever may not send it is answered as for a command nobody
    /// knows, whatever it says. The same holds for `Xforward`.
    Xclient {
        client: Result<ForwardedClient<T>, Error>,
    },
    /// The client that gave the next message to the relay.
    Xforward {
        client: Result<ForwardedClient<T>, Error>,
    },
    StartTls,
    Data,
    Rset,
    Quit,
}

impl<T> Request<T> {
    /// Returns the SMTP command name for this request variant.
    pub fn name(&self) -> &'static str {
        match self {
            Request::Ehlo { .. } => "EHLO",
            Request::Helo { .. } => "HELO",
            Request::Lhlo { .. } => "LHLO",
            Request::Mail { .. } => "MAIL",
            Request::Rcpt { .. } => "RCPT",
            Request::Data => "DATA",
            Request::Bdat { .. } => "BDAT",
            Request::Auth { .. } => "AUTH",
            Request::Noop { .. } => "NOOP",
            Request::Vrfy { .. } => "VRFY",
            Request::Expn { .. } => "EXPN",
            Request::Help { .. } => "HELP",
            Request::Etrn { .. } => "ETRN",
            Request::Atrn { .. } => "ATRN",
            Request::Burl { .. } => "BURL",
            Request::Xclient { .. } => "XCLIENT",
            Request::Xforward { .. } => "XFORWARD",
            Request::StartTls => "STARTTLS",
            Request::Rset => "RSET",
            Request::Quit => "QUIT",
        }
    }
}

impl Request<Cow<'_, str>> {
    pub fn into_owned(self) -> Request<String> {
        match self {
            Request::Ehlo { host } => Request::Ehlo {
                host: host.into_owned(),
            },
            Request::Lhlo { host } => Request::Lhlo {
                host: host.into_owned(),
            },
            Request::Helo { host } => Request::Helo {
                host: host.into_owned(),
            },
            Request::Mail { from } => Request::Mail {
                from: from.into_owned(),
            },
            Request::Rcpt { to } => Request::Rcpt {
                to: to.into_owned(),
            },
            Request::Bdat {
                chunk_size,
                is_last,
            } => Request::Bdat {
                chunk_size,
                is_last,
            },
            Request::Auth {
                mechanism,
                initial_response,
            } => Request::Auth {
                mechanism,
                initial_response,
            },
            Request::Noop { value } => Request::Noop {
                value: value.into_owned(),
            },
            Request::Vrfy { value, smtp_utf8 } => Request::Vrfy {
                value: value.into_owned(),
                smtp_utf8,
            },
            Request::Expn { value, smtp_utf8 } => Request::Expn {
                value: value.into_owned(),
                smtp_utf8,
            },
            Request::Help { value } => Request::Help {
                value: value.into_owned(),
            },
            Request::Etrn { name } => Request::Etrn {
                name: name.into_owned(),
            },
            Request::Atrn { domains } => Request::Atrn {
                domains: domains.into_iter().map(Cow::into_owned).collect(),
            },
            Request::Burl { uri, is_last } => Request::Burl {
                uri: uri.into_owned(),
                is_last,
            },
            Request::Xclient { client } => Request::Xclient {
                client: client.map(ForwardedClient::into_owned),
            },
            Request::Xforward { client } => Request::Xforward {
                client: client.map(ForwardedClient::into_owned),
            },
            Request::StartTls => Request::StartTls,
            Request::Data => Request::Data,
            Request::Rset => Request::Rset,
            Request::Quit => Request::Quit,
        }
    }
}

/// What a client that signs in sends, as it is on the line: it holds the secret
/// in base64, so it is wiped, and `Debug` does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientResponse(Zeroizing<Vec<u8>>);

impl ClientResponse {
    pub(crate) fn new(text: &[u8]) -> Self {
        Self(Zeroizing::new(text.to_vec()))
    }

    /// `=` is an empty one where a line with nothing on it would be none at
    /// all (RFC 4954, section 4), and `*` gives up.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ClientResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientResponse(..)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailFrom<T> {
    /// As the peer wrote it, the quotes of a quoted local part included, but
    /// without its source route; empty for the null reverse path.
    pub address: T,
    pub flags: u64,
    pub size: usize,
    pub trans_id: Option<T>,
    pub by: i64,
    pub env_id: Option<T>,
    pub solicit: Option<T>,
    pub mtrk: Option<Mtrk<T>>,
    pub auth: Option<T>,
    pub hold_for: u64,
    pub hold_until: u64,
    pub mt_priority: i64,
}

impl MailFrom<Cow<'_, str>> {
    pub fn into_owned(self) -> MailFrom<String> {
        MailFrom {
            address: self.address.into_owned(),
            flags: self.flags,
            size: self.size,
            trans_id: self.trans_id.map(Cow::into_owned),
            by: self.by,
            env_id: self.env_id.map(Cow::into_owned),
            solicit: self.solicit.map(Cow::into_owned),
            mtrk: self.mtrk.map(Mtrk::into_owned),
            auth: self.auth.map(Cow::into_owned),
            hold_for: self.hold_for,
            hold_until: self.hold_until,
            mt_priority: self.mt_priority,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RcptTo<T> {
    /// As the peer wrote it, the quotes of a quoted local part included, but
    /// without its source route. Only `postmaster`, in any case, may stand
    /// without a domain.
    pub address: T,
    pub orcpt: Option<OriginalRecipient<T>>,
    pub rrvs: i64,
    pub flags: u64,
}

impl RcptTo<Cow<'_, str>> {
    pub fn into_owned(self) -> RcptTo<String> {
        RcptTo {
            address: self.address.into_owned(),
            orcpt: self.orcpt.map(OriginalRecipient::into_owned),
            rrvs: self.rrvs,
            flags: self.flags,
        }
    }
}

/// The value of `ORCPT` (RFC 3461, section 4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginalRecipient<T> {
    /// The type as the peer wrote it, whatever it is.
    pub kind: T,
    /// Decoded: from the form of RFC 6533 when the type is `utf-8`, in any
    /// case, and from xtext, so to printable ASCII, for any other.
    pub address: T,
}

impl OriginalRecipient<Cow<'_, str>> {
    pub fn into_owned(self) -> OriginalRecipient<String> {
        OriginalRecipient {
            kind: self.kind.into_owned(),
            address: self.address.into_owned(),
        }
    }
}

/// What one `XCLIENT` or `XFORWARD` says of the client a relay had the mail
/// from. The other attributes of the two commands are left out, whatever they
/// say. Shown by `Debug` without its content.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ForwardedClient<T> {
    pub address: Forwarded<IpAddr>,
    /// Decoded: printable ASCII without a space or a character that has a
    /// meaning in a header. Unchecked otherwise, as that of `Ehlo`.
    pub helo: Forwarded<T>,
}

impl ForwardedClient<Cow<'_, str>> {
    pub fn into_owned(self) -> ForwardedClient<String> {
        ForwardedClient {
            address: self.address,
            helo: match self.helo {
                Forwarded::NotGiven => Forwarded::NotGiven,
                Forwarded::Unavailable => Forwarded::Unavailable,
                Forwarded::Known(helo) => Forwarded::Known(helo.into_owned()),
            },
        }
    }
}

/// The value of an attribute of `XCLIENT` or `XFORWARD`.
#[derive(Default, Clone, PartialEq, Eq)]
pub enum Forwarded<V> {
    /// Not in this command.
    #[default]
    NotGiven,
    /// Not known to the relay, or not usable.
    Unavailable,
    Known(V),
}

/// Shows which one it is: the client of a relay is somebody, who has no
/// place in a log.
impl<V> fmt::Debug for Forwarded<V> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Forwarded::NotGiven => "NotGiven",
            Forwarded::Unavailable => "Unavailable",
            Forwarded::Known(_) => "Known",
        })
    }
}

pub const MAIL_BODY_7BIT: u64 = 1 << 0;
pub const MAIL_BODY_8BITMIME: u64 = 1 << 1;
pub const MAIL_BODY_BINARYMIME: u64 = 1 << 2;
pub const MAIL_RET_FULL: u64 = 1 << 3;
pub const MAIL_RET_HDRS: u64 = 1 << 4;
pub const MAIL_SMTPUTF8: u64 = 1 << 5;
pub const MAIL_REQUIRETLS: u64 = 1 << 6;
pub const MAIL_CONPERM: u64 = 1 << 7;
pub const MAIL_BY_NOTIFY: u64 = 1 << 8;
pub const MAIL_BY_RETURN: u64 = 1 << 9;
pub const MAIL_BY_TRACE: u64 = 1 << 10;

pub const RCPT_NOTIFY_SUCCESS: u64 = 1 << 0;
pub const RCPT_NOTIFY_FAILURE: u64 = 1 << 1;
pub const RCPT_NOTIFY_DELAY: u64 = 1 << 2;
pub const RCPT_NOTIFY_NEVER: u64 = 1 << 3;
pub const RCPT_CONNEG: u64 = 1 << 4;
pub const RCPT_RRVS_REJECT: u64 = 1 << 5;
pub const RCPT_RRVS_CONTINUE: u64 = 1 << 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mtrk<T> {
    pub certifier: T,
    pub timeout: u64,
}

impl Mtrk<Cow<'_, str>> {
    pub fn into_owned(self) -> Mtrk<String> {
        Mtrk {
            certifier: self.certifier.into_owned(),
            timeout: self.timeout,
        }
    }
}

pub const AUTH_SCRAM_SHA_256_PLUS: u64 = 1u64 << 0;
pub const AUTH_SCRAM_SHA_256: u64 = 1u64 << 1;
pub const AUTH_SCRAM_SHA_1_PLUS: u64 = 1u64 << 2;
pub const AUTH_SCRAM_SHA_1: u64 = 1u64 << 3;
pub const AUTH_OAUTHBEARER: u64 = 1u64 << 4;
pub const AUTH_XOAUTH: u64 = 1u64 << 5;
pub const AUTH_XOAUTH2: u64 = 1u64 << 6;
pub const AUTH_9798_M_DSA_SHA1: u64 = 1u64 << 7;
pub const AUTH_9798_M_ECDSA_SHA1: u64 = 1u64 << 8;
pub const AUTH_9798_M_RSA_SHA1_ENC: u64 = 1u64 << 9;
pub const AUTH_9798_U_DSA_SHA1: u64 = 1u64 << 10;
pub const AUTH_9798_U_ECDSA_SHA1: u64 = 1u64 << 11;
pub const AUTH_9798_U_RSA_SHA1_ENC: u64 = 1u64 << 12;
pub const AUTH_EAP_AES128: u64 = 1u64 << 13;
pub const AUTH_EAP_AES128_PLUS: u64 = 1u64 << 14;
pub const AUTH_ECDH_X25519_CHALLENGE: u64 = 1u64 << 15;
pub const AUTH_ECDSA_NIST256P_CHALLENGE: u64 = 1u64 << 16;
pub const AUTH_EXTERNAL: u64 = 1u64 << 17;
pub const AUTH_GS2_KRB5: u64 = 1u64 << 18;
pub const AUTH_GS2_KRB5_PLUS: u64 = 1u64 << 19;
pub const AUTH_GSS_SPNEGO: u64 = 1u64 << 20;
pub const AUTH_GSSAPI: u64 = 1u64 << 21;
pub const AUTH_KERBEROS_V4: u64 = 1u64 << 22;
pub const AUTH_KERBEROS_V5: u64 = 1u64 << 23;
pub const AUTH_NMAS_SAMBA_AUTH: u64 = 1u64 << 24;
pub const AUTH_NMAS_AUTHEN: u64 = 1u64 << 25;
pub const AUTH_NMAS_LOGIN: u64 = 1u64 << 26;
pub const AUTH_NTLM: u64 = 1u64 << 27;
pub const AUTH_OAUTH10A: u64 = 1u64 << 28;
pub const AUTH_OPENID20: u64 = 1u64 << 29;
pub const AUTH_OTP: u64 = 1u64 << 30;
pub const AUTH_SAML20: u64 = 1u64 << 31;
pub const AUTH_SECURID: u64 = 1u64 << 32;
pub const AUTH_SKEY: u64 = 1u64 << 33;
pub const AUTH_SPNEGO: u64 = 1u64 << 34;
pub const AUTH_SPNEGO_PLUS: u64 = 1u64 << 35;
pub const AUTH_SXOVER_PLUS: u64 = 1u64 << 36;
pub const AUTH_CRAM_MD5: u64 = 1u64 << 37;
pub const AUTH_DIGEST_MD5: u64 = 1u64 << 38;
pub const AUTH_LOGIN: u64 = 1u64 << 39;
pub const AUTH_PLAIN: u64 = 1u64 << 40;
pub const AUTH_ANONYMOUS: u64 = 1u64 << 41;

pub const EXT_8BIT_MIME: u32 = 1 << 0;
pub const EXT_ATRN: u32 = 1 << 1;
pub const EXT_AUTH: u32 = 1 << 2;
pub const EXT_BINARY_MIME: u32 = 1 << 3;
pub const EXT_BURL: u32 = 1 << 4;
pub const EXT_CHECKPOINT: u32 = 1 << 5;
pub const EXT_CHUNKING: u32 = 1 << 6;
pub const EXT_CONNEG: u32 = 1 << 7;
pub const EXT_CONPERM: u32 = 1 << 8;
pub const EXT_DELIVER_BY: u32 = 1 << 9;
pub const EXT_DSN: u32 = 1 << 10;
pub const EXT_ENHANCED_STATUS_CODES: u32 = 1 << 11;
pub const EXT_ETRN: u32 = 1 << 12;
pub const EXT_FUTURE_RELEASE: u32 = 1 << 13;
pub const EXT_HELP: u32 = 1 << 14;
pub const EXT_MT_PRIORITY: u32 = 1 << 15;
pub const EXT_MTRK: u32 = 1 << 16;
pub const EXT_NO_SOLICITING: u32 = 1 << 17;
pub const EXT_ONEX: u32 = 1 << 18;
pub const EXT_PIPELINING: u32 = 1 << 19;
pub const EXT_REQUIRE_TLS: u32 = 1 << 20;
pub const EXT_RRVS: u32 = 1 << 21;
pub const EXT_SIZE: u32 = 1 << 22;
pub const EXT_SMTP_UTF8: u32 = 1 << 23;
pub const EXT_START_TLS: u32 = 1 << 24;
pub const EXT_VERB: u32 = 1 << 25;
pub const EXT_EXPN: u32 = 1 << 26;
pub const EXT_VRFY: u32 = 1 << 27;
/// This one and the next are written with every attribute the parser takes.
pub const EXT_XCLIENT: u32 = 1 << 28;
pub const EXT_XFORWARD: u32 = 1 << 29;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MtPriority {
    #[default]
    Mixer,
    Stanag4406,
    Nsep,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EhloResponse<T: Display> {
    pub hostname: T,
    pub capabilities: u32,

    pub auth_mechanisms: u64,
    pub deliver_by: u64,
    pub future_release_interval: u64,
    pub future_release_datetime: u64,
    pub mt_priority: MtPriority,
    pub no_soliciting: Option<String>,
    pub size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response<T: Display> {
    pub code: u16,
    /// The parts of the enhanced status code (RFC 3463), all 0 for a reply
    /// that has none.
    pub esc: [u16; 3],
    pub message: T,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    PositiveCompletion = 2,
    PositiveIntermediate = 3,
    TransientNegativeCompletion = 4,
    PermanentNegativeCompletion = 5,
    Invalid = 0,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Syntax = 0,
    Information = 1,
    Connections = 2,
    Unspecified3 = 3,
    Unspecified4 = 4,
    MailSystem = 5,
    Invalid = 6,
}

/// Why nothing, or no command, came out of what was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Everything read so far was taken in; the line, the data or the reply
    /// goes on.
    NeedsMoreData,
    /// A bare CR or a bare LF, or in a command line a NUL. Two servers may
    /// disagree on where such a line ends, which is what SMTP smuggling is
    /// made of.
    InvalidFraming,
    /// A command line other than a `BDAT`, or a text line of a message, longer
    /// than the receiver was told to take.
    LineTooLong,
    /// The same of a line that signs in, for a receiver that has a length for
    /// those: RFC 4954, section 4, has a reply of its own for it.
    CredentialsTooLong,
    /// A command line that is not UTF-8, or that holds what shows as another
    /// line or in another order: a control character, a line or paragraph
    /// separator, a bidirectional control.
    InvalidCharacter,
    /// A line that starts with `BDAT` and is no such command, whatever is
    /// wrong with it but its framing. The chunk follows all the same, and
    /// nothing tells where it ends: whoever goes on reading takes message
    /// data for commands, so the connection has to be closed.
    InvalidChunk,
    UnknownCommand,
    InvalidSenderAddress,
    InvalidRecipientAddress,
    SyntaxError {
        syntax: &'static str,
    },
    InvalidParameter {
        param: &'static str,
    },
    RepeatedParameter {
        param: String,
    },
    UnsupportedParameter {
        param: String,
    },
    ResponseTooLong,
    InvalidResponse {
        code: u16,
    },
}

/// What stops the parser at the end of its line, which no line holds.
pub(crate) const LF: u8 = b'\n';

/// Whether `ch` has no place in text shown on one line: it ends the line for
/// some reader, or shows what follows in another order. A test of `fuzz/`
/// compares this with `is_one_line` of `tabellarius-types`, which a fork that
/// depends on no crate of the workspace cannot call.
pub(crate) fn is_out_of_line(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{2028}' | '\u{2029}'
                | '\u{061c}' | '\u{200e}' | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// `text` with a space for each character that is no text, its LFs kept.
pub(crate) fn shown_on_its_lines(text: &str) -> String {
    text.chars()
        .map(|ch| match ch {
            '\n' => ch,
            _ if is_out_of_line(ch) => ' ',
            _ => ch,
        })
        .collect()
}

/// Text for a person: what is not UTF-8 shows as U+FFFD.
pub(crate) trait IntoString: Sized {
    fn into_string(self) -> String;
}

impl IntoString for Vec<u8> {
    fn into_string(self) -> String {
        String::from_utf8(self)
            .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
    }
}

impl<T: Default> Default for MailFrom<T> {
    fn default() -> Self {
        Self {
            address: Default::default(),
            flags: Default::default(),
            size: Default::default(),
            trans_id: Default::default(),
            by: Default::default(),
            env_id: Default::default(),
            solicit: Default::default(),
            mtrk: Default::default(),
            auth: Default::default(),
            hold_for: Default::default(),
            hold_until: Default::default(),
            mt_priority: Default::default(),
        }
    }
}

impl<T: Default> Default for RcptTo<T> {
    fn default() -> Self {
        Self {
            address: Default::default(),
            orcpt: Default::default(),
            rrvs: Default::default(),
            flags: Default::default(),
        }
    }
}

impl<T: Display> AsRef<EhloResponse<T>> for EhloResponse<T> {
    fn as_ref(&self) -> &EhloResponse<T> {
        self
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NeedsMoreData => write!(f, "Needs more data"),
            Error::InvalidFraming => write!(f, "Bare CR, bare LF or NUL"),
            Error::LineTooLong => write!(f, "Line too long"),
            Error::CredentialsTooLong => write!(f, "Line of credentials too long"),
            Error::InvalidCharacter => write!(f, "Not UTF-8, or a character that is no text"),
            Error::InvalidChunk => write!(f, "Invalid BDAT command"),
            Error::UnknownCommand => write!(f, "Unknown command"),
            Error::InvalidSenderAddress => write!(f, "Invalid sender address"),
            Error::InvalidRecipientAddress => write!(f, "Invalid recipient address"),
            Error::SyntaxError { syntax } => write!(f, "Syntax error: {}", syntax),
            Error::InvalidParameter { param } => write!(f, "Invalid parameter: {}", param),
            Error::RepeatedParameter { param } => write!(f, "Repeated parameter: {}", param),
            Error::UnsupportedParameter { param } => {
                write!(f, "Unsupported parameter: {}", param)
            }
            Error::ResponseTooLong => write!(f, "Response too long"),
            Error::InvalidResponse { code } => write!(f, "Invalid response: {}", code),
        }
    }
}

impl std::error::Error for Error {}
