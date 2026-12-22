//! What a message says about itself: its thread headers, its addresses, its
//! subject and the tree of its parts, read within the limits of
//! [`tabellarius_types::limits`] (AD-15).
//!
//! [`read`] takes any bytes and always gives a [`Message`], which says
//! whether it is whole. [`Bodies`] then gives the bytes of a part without
//! parsing again. The crate is pure: it reads no clock, does no I/O and
//! keeps no state, and no type of `mail-parser`, on which it is built,
//! appears in what it gives.
//!
//! It does not check that the sender is who the message says, nor clean
//! HTML: a text it gives is safe to show on one line, not to put in a page
//! without escaping it.
//!
//! Text in a charset of several bytes per character other than UTF-8 and
//! UTF-16 is read as UTF-8: `mail-parser` needs one more dependency for
//! those. Most of it is replaced by U+FFFD (Shift_JIS, GB18030), but
//! ISO-2022-JP is made of ASCII: it gives ordinary letters that mean
//! nothing, and only the escapes between them are replaced.

#![forbid(unsafe_code)]

mod addresses;
mod bodies;
mod file_name;
mod growth;
mod headers;
mod identifiers;
mod kept;
mod message;
mod read;
mod scan;
mod shown;
mod subject;

pub use bodies::{Bodies, BodyError};
pub use message::{
    AddressGroup, Content, Date, Disposition, FileName, Header, Limit, Mailbox, Message, Part,
    Source, TransferEncoding,
};
pub use read::read;
