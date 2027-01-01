//! What a message says about itself: its thread headers, its addresses, its
//! subject and the tree of its parts, read within the limits of
//! [`tabellarius_types::limits`] (AD-15).
//!
//! [`read`] takes any bytes and always gives a [`Message`], which says
//! whether it is whole. [`Bodies`] then gives the bytes of a part without
//! parsing again, and [`searchable_text`] the text a search reads. The crate
//! is pure: it reads no clock, does no I/O and keeps no state, and no type of
//! `mail-parser`, on which it is built, appears in what it gives.
//!
//! [`Html`] reads an HTML text ([`Bodies::text`] gives that of a part), and
//! gives a clean page or the style of each of its texts. That page alone is
//! safe to show as HTML: any other text the crate gives is safe to show on
//! one line, not to put in a page without escaping it. The crate does not
//! check that the sender is who the message says.
//!
//! [`OutgoingHeader`] reads the header of a message that is to be sent, where a
//! doubt is a refusal, and writes it without what nobody is to see.
//!
//! [`delivery_report`] reads what a server that gave a message back says of it.
//!
//! [`SignedFieldsReader`] and [`RelaxedBody`] give what a DKIM signature covers of a
//! message, for who signs it.
//!
//! [`PictureHeader`] reads what a picture says of itself, without decoding it.
//!
//! [`examine`] says what a file is by its bytes and what an archive names, for
//! who decides whether it may be taken. It decompresses nothing.
//!
//! Text is read in the charset it names, those of several bytes per
//! character included, which `mail-parser` leaves to `encoding_rs`. One in a
//! charset nobody knows, or that the encoding standard of the WHATWG does not
//! decode on purpose (ISO-2022-KR, HZ), is read as UTF-8: it shows the
//! letters it is written with. What does not decode is replaced by U+FFFD. What is stored is never the text: the ranges
//! of a message are those of its bytes as they came.

#![forbid(unsafe_code)]

mod addresses;
mod at_sign;
mod authentication;
mod bodies;
mod charset;
mod css;
mod delivery_report;
mod described;
mod dkim;
mod file;
mod file_name;
mod growth;
mod header_texts;
mod headers;
mod html;
mod identifiers;
mod kept;
mod left_out;
mod message;
mod outgoing;
mod parameters;
mod picture;
mod read;
mod scan;
mod searchable;
mod shown;
mod steps;
mod subject;
mod transfer;
mod words;

#[cfg(test)]
#[path = "../tests/support/choice.rs"]
mod choice;
#[cfg(test)]
#[path = "../tests/support/hostile.rs"]
mod hostile;

pub use at_sign::has_at_sign;
pub use authentication::{AuthenticationResults, MethodResult, Unclaimed, authentication_results};
pub use bodies::{Bodies, BodyError, PageStart};
pub use charset::decoded_text;
pub use css::colors::Color;
pub use delivery_report::{
    DeliveryReport, Diagnostic, EnhancedCode, ReportSource, ReportText, ReportedAction,
    ReportedRecipient, delivery_report,
};
pub use described::{
    address_entries, fields, unfolded, written_address_entries, written_identifier,
    written_parameters,
};
pub use dkim::{
    COVERED_FIELDS, RelaxedBody, SEALED_FIELDS, SignedFields, SignedFieldsReader, relaxed_field,
};
pub use file::{
    Examined, FileKind, FileNames, FileReader, Format, Stopped, Unread, examine, extension,
    extension_of_type, saved_name,
};
pub use header_texts::header_texts;
pub use html::{
    BlockRemote, CONTAINER_CLASS, CleanHtml, Hiding, Hidings, Html, ImagesLeftOut, LinkKind,
    LinkTarget, MessageUrl, Outline, PageLink, PagePicture, PictureSource, RewriteUrl, Shown,
    StyledText, StyledTexts, TextStyle, UrlKind, UrlUse, percent_decoded,
};
pub use left_out::WithoutFields;
pub use message::{
    AddressEntry, AddressGroup, Content, Date, Disposition, FileName, Header, Limit, Mailbox,
    Message, Part, Source, TransferEncoding,
};
pub use outgoing::{InvalidHeader, OutgoingHeader};
pub use picture::{GifFrames, PictureHeader, PictureType, is_other_picture, show_first_frame};
pub use read::read;
pub use searchable::searchable_text;
pub use shown::{TextPart, text_parts};
pub use transfer::{Decoding, Stretches};
