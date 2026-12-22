//! What the server offers in its reply to `EHLO`.

use smtp_proto_tab::{
    EXT_8BIT_MIME, EXT_CHUNKING, EXT_DSN, EXT_ENHANCED_STATUS_CODES, EXT_PIPELINING, EXT_SIZE,
    EXT_SMTP_UTF8,
};
use tabellarius_types::limits::SMTP_COMMAND_LINE_BYTES;

/// An extension offered.
struct Extension {
    /// Its bit in a reply to `EHLO`.
    capability: u32,
    /// By how many bytes its RFC lengthens the longest `MAIL` or `RCPT`.
    lengthens_by: usize,
}

const fn extension(capability: u32, lengthens_by: usize) -> Extension {
    Extension {
        capability,
        lengthens_by,
    }
}

/// Every extension offered.
const OFFERED: &[Extension] = &[
    // RFC 1870, section 3.
    extension(EXT_SIZE, 26),
    extension(EXT_PIPELINING, 0),
    // RFC 6152, section 2.
    extension(EXT_8BIT_MIME, 17),
    // RFC 6531, section 3.1.
    extension(EXT_SMTP_UTF8, 10),
    extension(EXT_CHUNKING, 0),
    // RFC 3461, section 4: 1036 bytes in all.
    extension(EXT_DSN, 524),
    extension(EXT_ENHANCED_STATUS_CODES, 0),
];

/// The bits of every extension offered.
pub(crate) const CAPABILITIES: u32 = {
    let (mut bits, mut index) = (0, 0);
    while index < OFFERED.len() {
        bits |= OFFERED[index].capability;
        index += 1;
    }
    bits
};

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
