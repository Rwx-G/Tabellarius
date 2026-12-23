//! What the server offers in its reply to `EHLO`.

use smtp_proto_tab::{
    EXT_8BIT_MIME, EXT_CHUNKING, EXT_DSN, EXT_ENHANCED_STATUS_CODES, EXT_PIPELINING, EXT_SIZE,
    EXT_SMTP_UTF8, EXT_START_TLS, EXT_XCLIENT, EXT_XFORWARD,
};
use tabellarius_types::limits::{INBOUND_ORIGINAL_RECIPIENT_MAX_BYTES, SMTP_COMMAND_LINE_BYTES};

/// An extension offered.
struct Extension {
    /// Its bit in a reply to `EHLO`.
    capability: u32,
    /// By how many bytes its document lengthens the longest command.
    lengthens_by: usize,
    offered: Offered,
}

/// When an extension is offered.
#[derive(Clone, Copy)]
enum Offered {
    Always,
    /// While the session may still be encrypted.
    BeforeTls,
    ToTrustedRelay,
}

const fn extension(capability: u32, lengthens_by: usize, offered: Offered) -> Extension {
    Extension {
        capability,
        lengthens_by,
        offered,
    }
}

/// Every extension there is.
const OFFERED: &[Extension] = &[
    // RFC 1870, section 3.
    extension(EXT_SIZE, 26, Offered::Always),
    extension(EXT_PIPELINING, 0, Offered::Always),
    // RFC 6152, section 2.
    extension(EXT_8BIT_MIME, 17, Offered::Always),
    // RFC 6531, section 3.1.
    extension(EXT_SMTP_UTF8, 10, Offered::Always),
    extension(EXT_CHUNKING, 0, Offered::Always),
    // RFC 3461, section 4: 1036 bytes in all.
    extension(EXT_DSN, 524, Offered::Always),
    extension(EXT_ENHANCED_STATUS_CODES, 0, Offered::Always),
    extension(EXT_START_TLS, 0, Offered::BeforeTls),
    // A relay cuts what is longer than an ordinary command into several
    // (XCLIENT_README and XFORWARD_README of Postfix).
    extension(EXT_XCLIENT, 0, Offered::ToTrustedRelay),
    extension(EXT_XFORWARD, 0, Offered::ToTrustedRelay),
];

/// The bits of the extensions offered to a peer.
pub(crate) fn capabilities(may_start_tls: bool, is_trusted_relay: bool) -> u32 {
    let offered = OFFERED.iter().filter(|extension| match extension.offered {
        Offered::Always => true,
        Offered::BeforeTls => may_start_tls,
        Offered::ToTrustedRelay => is_trusted_relay,
    });
    offered.fold(0, |bits, extension| bits | extension.capability)
}

/// The longest command line taken, its CRLF included: a peer may use every
/// extension at once.
pub(crate) const LONGEST_COMMAND_LINE: usize = {
    let (mut longest, mut index) = (SMTP_COMMAND_LINE_BYTES, 0);
    while index < OFFERED.len() {
        longest += OFFERED[index].lengthens_by;
        index += 1;
    }
    longest
};

const _: () = assert!(
    LONGEST_COMMAND_LINE <= INBOUND_ORIGINAL_RECIPIENT_MAX_BYTES,
    "a recipient may be taken whose `ORCPT` no record can hold"
);
