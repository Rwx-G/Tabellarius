//! What describes a message or a part to a client that wants it as it is
//! written: the fields of a header, the parameters of one, its addresses.
//!
//! The caller bounds what it gives: nothing here is longer than a small
//! multiple of that.

use crate::addresses::entries;
use crate::identifiers::identifier_of;
use crate::kept::Stops;
use crate::message::AddressEntry;
use crate::parameters::{Parameter, parameters};

/// The fields of a raw `header`, in order: the name of each and its value as
/// it is written, folds included. A line that is no field is left out.
///
/// ```
/// let header = b"Subject: a\r\n b\r\nnot a field\r\nTo : c\r\n\r\n";
/// let fields: Vec<_> = tabellarius_mime::fields(header).collect();
/// assert_eq!(fields, [(&b"Subject"[..], &b" a\r\n b"[..]), (b"To", b" c")]);
/// ```
pub fn fields(header: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let mut rest = header;
    std::iter::from_fn(move || {
        while !rest.is_empty() {
            let mut end = 0;
            loop {
                let line = rest[end..].iter().position(|byte| *byte == b'\n');
                end = line.map_or(rest.len(), |line| end + line + 1);
                if !matches!(rest.get(end), Some(b' ' | b'\t')) {
                    break;
                }
            }
            let (field, after) = rest.split_at(end);
            rest = after;
            let field = field.strip_suffix(b"\n").unwrap_or(field);
            let field = field.strip_suffix(b"\r").unwrap_or(field);
            if let Some(colon) = field.iter().position(|byte| *byte == b':') {
                let name = field[..colon].trim_ascii_end();
                let is_name = |name: &[u8]| name.iter().all(u8::is_ascii_graphic);
                if !name.is_empty() && is_name(name) {
                    return Some((name, &field[colon + 1..]));
                }
            }
        }
        None
    })
}

/// A raw `value` on one line, without what stands around it.
pub fn unfolded(value: &[u8]) -> Vec<u8> {
    let kept = |byte: &u8| !matches!(byte, b'\r' | b'\n' | b'\0');
    value.trim_ascii().iter().copied().filter(kept).collect()
}

/// The identifier in a raw `value` of `Content-ID`, without its angle brackets,
/// as [`Part::content_id`](crate::Part::content_id) has it.
///
/// ```
/// let id = tabellarius_mime::written_identifier(b" <a@example.org> (one)");
/// assert_eq!(id.as_deref(), Some("a@example.org"));
/// ```
pub fn written_identifier(value: &[u8]) -> Option<String> {
    identifier_of(value, &mut Stops::default())
}

/// The first `most` parameters of a raw `value` of `Content-Type` or
/// `Content-Disposition`, with the names and the values they are written
/// with: neither the sections of RFC 2231 nor encoded words are decoded.
///
/// ```
/// let value = b" text/plain; Charset=utf-8; name=\"a \\\"b\\\"\"";
/// let parameters = tabellarius_mime::written_parameters(value, 9);
/// assert_eq!(parameters[0], (b"charset".to_vec(), b"utf-8".to_vec()));
/// assert_eq!(parameters[1], (b"name".to_vec(), b"a \"b\"".to_vec()));
/// ```
pub fn written_parameters(value: &[u8], most: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut found = Vec::new();
    // What comes before the first one is the type.
    let start = value.iter().position(|byte| *byte == b';');
    let Some(start) = start.filter(|_| most > 0) else {
        return found;
    };
    parameters(&value[start..], |parameter| {
        if let Parameter::Value {
            name,
            value,
            is_quoted,
        } = parameter
        {
            let mut value = unfolded(value);
            if is_quoted {
                let mut is_escaped = false;
                value.retain(|byte| {
                    is_escaped = *byte == b'\\' && !is_escaped;
                    !is_escaped
                });
            }
            found.push((unfolded(name), value));
        }
        found.len() < most
    });
    found
}

/// Gives the addresses of a raw `value` to `take`, one at a time, as
/// [`read`](crate::read()) has those of a message, but however many there are.
/// The end of a value that was `cut` is missing: what it was cut in is not
/// given, since the start of an address is another one. Says where it starts:
/// a long value is read in pieces, each from there.
///
/// ```
/// use tabellarius_mime::{AddressEntry, address_entries};
///
/// let addresses = |value: &[u8], cut| {
///     let mut found = Vec::new();
///     address_entries(value, cut, |entry| match entry {
///         AddressEntry::Mailbox(mailbox) => found.extend(mailbox.address),
///         AddressEntry::Group(_) | AddressEntry::GroupEnd => {}
///     });
///     found
/// };
/// let value = b"a@example.org, b@example.co";
/// assert_eq!(addresses(value, false), ["a@example.org", "b@example.co"]);
/// assert_eq!(addresses(value, true), ["a@example.org"]);
/// ```
pub fn address_entries(value: &[u8], cut: bool, mut take: impl FnMut(AddressEntry)) -> usize {
    written_address_entries(value, cut, |entry, _| take(entry))
}

/// The same as [`address_entries`], with each entry as it was written: what
/// stands between its separators, for whoever has to know what is in one that
/// has no address.
///
/// ```
/// use tabellarius_mime::written_address_entries;
///
/// let mut written = Vec::new();
/// written_address_entries(b"Smith, John <j@example.org>", false, |_, text| {
///     written.push(text.to_vec());
/// });
/// assert_eq!(written, [&b"Smith"[..], b" John <j@example.org>"]);
/// ```
pub fn written_address_entries(
    value: &[u8],
    cut: bool,
    mut take: impl FnMut(AddressEntry, &[u8]),
) -> usize {
    let take = |entry, written: &[u8]| {
        take(entry, written);
        true
    };
    entries(value, cut, &mut Stops::default(), take).unwrap_or(value.len())
}
